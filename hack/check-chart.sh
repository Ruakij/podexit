#!/bin/sh
# Lints the chart, renders it for every values file under charts/podexit/ci, checks
# the output with kubeconform and asserts what the security model promises.
set -eu

chart=charts/podexit
release_ns=podexit
schemas='https://raw.githubusercontent.com/datreeio/CRDs-catalog/main/{{.Group}}/{{.ResourceKind}}_{{.ResourceAPIVersion}}.json'
kubeconform=${KUBECONFORM:-kubeconform}
fail=0

# Every driver key has a helm-docs comment.
missing=$(awk '
	/^tunnel:/ { in_t = 1; next }
	in_t && /^[^ #]/ { in_t = 0 }
	in_t && /^ +[A-Za-z0-9]+: *[^ ]/ && prev !~ /^ *#/ { print "tunnel key without a comment: " $0 }
	{ if ($0 !~ /^ *$/) prev = $0 }
' "$chart/values.yaml")
if [ -n "$missing" ]; then
	echo "$missing" >&2
	fail=1
fi

helm lint "$chart" -f "$chart/ci/fou-vpn-values.yaml"

for f in "$chart"/ci/*-values.yaml; do
	echo "== $f"
	dir=$(mktemp -d)
	out=$dir/out.yaml
	helm template ci "$chart" -n "$release_ns" -f "$f" >"$out"
	"$kubeconform" -strict -summary -kubernetes-version 1.33.0 \
		-schema-location default -schema-location "$schemas" "$out"

	# Without tls.existingSecret the controller keeps its own certificate, so the
	# release has no cert-manager object, no rendered caBundle and no mounted
	# certificate, and the RBAC for it is limited by name.
	if grep -q 'cert-manager.io' "$out"; then
		echo "$f: the default mode renders a cert-manager object or annotation" >&2
		fail=1
	fi
	if grep -q 'caBundle' "$out"; then
		echo "$f: the chart renders a caBundle, the controller writes it" >&2
		fail=1
	fi
	if grep -q 'secretName:' "$out"; then
		echo "$f: the controller mounts a Secret in the default mode" >&2
		fail=1
	fi
	if ! grep -q -- '- -tls-mode=self' "$out"; then
		echo "$f: the controller does not run with -tls-mode=self" >&2
		fail=1
	fi
	if [ "$(grep -c '^kind: ClusterRole$' "$out")" != 2 ] || [ "$(grep -c '^kind: ClusterRoleBinding$' "$out")" != 2 ]; then
		echo "$f: want two ClusterRoles and two ClusterRoleBindings, one for the webhook configuration and one for the startup check" >&2
		fail=1
	fi
	if ! awk -v RS='---' '/\nkind: ClusterRole\n/ && /resources: \[mutatingwebhookconfigurations\]/ { n++; if (gsub(/verbs:/, "&") == 1 && /resourceNames: \[ci-podexit-controller-podexit\]/ && /verbs: \[get, patch\]/) ok++ } END { exit !(n == 1 && ok == 1) }' "$out"; then
		echo "$f: the webhook ClusterRole is not get and patch on the one MutatingWebhookConfiguration by name" >&2
		fail=1
	fi
	if ! awk -v RS='---' '/\nkind: ClusterRole\n/ && /name: ci-podexit-controller-podexit-cluster\n/ { n++; if (gsub(/verbs:/, "&") == 2 && /resources: \[nodes\]/ && gsub(/verbs: \[list\]/, "&") == 2 && /resources: \[servicecidrs\]/ && !/watch|create|update|patch|delete|\*/) ok++ } END { exit !(n == 1 && ok == 1) }' "$out"; then
		echo "$f: the startup check ClusterRole is not list on nodes and list on servicecidrs" >&2
		fail=1
	fi
	# The controller gets and updates the one Secret by name and cannot create it: the chart
	# renders it empty, so an upgrade and a GitOps diff leave the controller data alone.
	if ! awk -v RS='---' '/\nkind: Role\n/ && /name: ci-podexit-controller-tls/ && /namespace: podexit/ { n++; if (gsub(/verbs:/, "&") == 1 && /resources: \[secrets\]\n    resourceNames: \[ci-podexit-controller-self-tls\]\n    verbs: \[get, update\]/) ok++ } END { exit !(n == 1 && ok == 1) }' "$out"; then
		echo "$f: the Secret Role is not get and update by resourceNames only" >&2
		fail=1
	fi
	if [ "$(awk -v RS='---' '/\nkind: (Cluster)?Role\n/' "$out" | grep -c 'resources: \[secrets\]')" != 1 ]; then
		echo "$f: something besides the Secret Role touches secrets" >&2
		fail=1
	fi
	if ! awk -v RS='---' '/\nkind: Secret\n/ && /name: ci-podexit-controller-self-tls\n/ && /namespace: podexit/ && /type: Opaque/ && /podexit.ruakij.github.io\/managed-by: podexit-controller\n/ && !/\ndata:/ && !/\nstringData:/ { ok++ } END { exit !(ok == 1) }' "$out" || [ "$(grep -c '^kind: Secret$' "$out")" != 1 ]; then
		echo "$f: want one empty Opaque Secret ci-podexit-controller-self-tls with the label podexit.ruakij.github.io/managed-by: podexit-controller" >&2
		fail=1
	fi
	# The Secret has a name of its own, so a Secret of tls.existingSecret is never adopted. The
	# controller can change only the CA bundle of its webhook.
	if ! grep -q -- '- -tls-secret=ci-podexit-controller-self-tls$' "$out" || grep -q 'resourceNames: \[ci-podexit-controller-tls\]' "$out"; then
		echo "$f: the self mode does not use a Secret name of its own" >&2
		fail=1
	fi
	for want in 'name: ci-podexit-controller-podexit-webhook' \
		'request.userInfo.username == "system:serviceaccount:podexit:ci-podexit-controller"' \
		'resourceNames: \[ci-podexit-controller-podexit\]'; do
		if ! grep -q -- "$want" "$out"; then
			echo "$f: the TLS policy does not render: $want" >&2
			fail=1
		fi
	done
	if [ "$(grep -c '^kind: ValidatingAdmissionPolicyBinding$' "$out")" != 3 ]; then
		echo "$f: want the guard binding, the require-sidecar binding and the webhook configuration binding" >&2
		fail=1
	fi
	# The controller mounts its token: the startup check reads the cluster.
	if ! awk -v RS='---' '/kind: ServiceAccount/ && /podexit-controller/ && index($0, "automountServiceAccountToken: true") { ok = 1 } END { exit !ok }' "$out"; then
		echo "$f: the controller ServiceAccount does not mount its token without tls.existingSecret" >&2
		fail=1
	fi
	if ! grep -q 'failurePolicy: Fail' "$out" || ! grep -q 'reinvocationPolicy: IfNeeded' "$out"; then
		echo "$f: the webhook is not failurePolicy Fail with reinvocation" >&2
		fail=1
	fi
	# Only the Service kubernetes of the namespace default is read, by name.
	if awk -v RS='---' '/resources: \[services\]/ && !/namespace: default\n/ { bad = 1 } /resources: \[services\]/ && !/resourceNames: \[kubernetes\]/ { bad = 1 } END { exit !bad }' "$out"; then
		echo "$f: a Role reads Services other than default/kubernetes, the gateway Service is found by DNS" >&2
		fail=1
	fi
	if awk -v RS='---' '/kind: Role\n/ && /pods\/eviction/ && !/name: ci-podexit-controller/ { bad = 1 } END { exit !bad }' "$out"; then
		echo "$f: pods/eviction is granted to something other than the controller" >&2
		fail=1
	fi
	if awk -v RS='---' '/kind: Role\n/ && /name: ci-podexit-gateway/ && (/eviction/ || /events/) { bad = 1 } END { exit !bad }' "$out"; then
		echo "$f: the gateway Role writes to the API" >&2
		fail=1
	fi
	if ! awk -v RS='---' '/kind: Service\n/ && /type: ClusterIP/ && /protocol: TCP/ && !/clusterIP: None/ { ok = 1 } END { exit !ok }' "$out"; then
		echo "$f: the control Service is not a ClusterIP Service on TCP" >&2
		fail=1
	fi
	if grep -q -E -- ' - -(gateway|webhook-url|webhook-ca|keepalive-misses|vpn-mtu)=' "$out"; then
		echo "$f: a removed flag is rendered" >&2
		fail=1
	fi
	# The gateway and the controller get the same shared flags.
	shared='^ +- -(gateway-service|image|local-cidrs|pod-cidr-ipv[46]|tunnel-[a-z0-9-]+|fou-port-ipv[46]|gue-port|vxlan-[a-z]+|routed-namespaces|v)='
	g=$(awk -v RS='---' '/kind: Deployment/ && /- gateway\n/' "$out" | grep -E -- "$shared" | sort)
	c=$(awk -v RS='---' '/kind: Deployment/ && /- controller\n/' "$out" | grep -E -- "$shared" | sort)
	if [ -z "$g" ] || [ "$g" != "$c" ]; then
		echo "$f: the gateway and the controller do not get the same shared flags" >&2
		fail=1
	fi
	if ! grep -q 'kind: ValidatingAdmissionPolicyBinding' "$out"; then
		echo "$f: the guard policy is missing" >&2
		fail=1
	fi
	rm -rf "$dir"
done

# tls.existingSecret mounts that Secret and runs the controller with
# -tls-mode=files. The chart renders no Secret, no cert-manager object or annotation, no
# webhook ClusterRole and no Secret RBAC. The controller keeps its token and its API server
# egress for the startup check.
for evict in true false; do
	sdir=$(mktemp -d)
	sec=$sdir/out.yaml
	helm template ci "$chart" -n "$release_ns" -f "$chart/ci/fou-vpn-values.yaml" --set tls.existingSecret=my-tls --set evict.enabled=$evict >"$sec"
	"$kubeconform" -strict -summary -kubernetes-version 1.33.0 \
		-schema-location default -schema-location "$schemas" "$sec"
	for want in '- -tls-mode=files' 'secretName: my-tls' 'mountPath: /etc/podexit/tls'; do
		if ! grep -q -- "$want" "$sec"; then
			echo "tls.existingSecret (evict $evict) does not render: $want" >&2
			fail=1
		fi
	done
	if grep -q -E 'cert-manager|^kind: (Certificate|Issuer|Secret)$|resources: \[(secrets|mutatingwebhookconfigurations)\]|-tls-mode=self|-tls-secret=|caBundle|userInfo.username' "$sec"; then
		echo "tls.existingSecret (evict $evict) renders a cert-manager object or annotation, a caBundle, the webhook ClusterRole, a Secret, Secret RBAC, a TLS policy or a self mode flag" >&2
		fail=1
	fi
	if ! awk -v RS='---' '/kind: ServiceAccount/ && /podexit-controller/ && index($0, "automountServiceAccountToken: true") { ok = 1 } END { exit !ok }' "$sec"; then
		echo "tls.existingSecret (evict $evict): the controller ServiceAccount does not mount its token" >&2
		fail=1
	fi
	rm -rf "$sdir"
done
# tls.caBundle is rendered base64 encoded, with tls.existingSecret only.
cab=$(helm template ci "$chart" -n "$release_ns" -f "$chart/ci/fou-vpn-values.yaml" --set tls.existingSecret=my-tls --set-string tls.caBundle=PEM)
if [ "$(printf '%s\n' "$cab" | grep -c '^      caBundle: UEVN$')" != 1 ] || [ "$(printf '%s\n' "$cab" | grep -c 'caBundle')" != 1 ]; then
	echo "tls.caBundle is not rendered once, base64 encoded, with tls.existingSecret" >&2
	fail=1
fi
# The inject annotation comes from controller.webhookAnnotations, the chart sets none.
inj=$(helm template ci "$chart" -n "$release_ns" -f "$chart/ci/fou-vpn-values.yaml" --set tls.existingSecret=my-tls \
	--set-string controller.webhookAnnotations.example\\.com/inject=podexit/ci)
if ! printf '%s\n' "$inj" | awk -v RS='---' '/\nkind: MutatingWebhookConfiguration\n/ && /example.com\/inject: podexit\/ci/ { ok = 1 } END { exit !ok }'; then
	echo "controller.webhookAnnotations does not reach the MutatingWebhookConfiguration" >&2
	fail=1
fi

# globalAnnotations and globalLabels reach every resource but no pod template, and the
# annotations of one resource win.
common=$(helm template ci "$chart" -n "$release_ns" -f "$chart/ci/fou-vpn-values.yaml" \
	--set-string globalAnnotations.example\\.com/a=common --set-string globalLabels.team=blue \
	--set-string controller.annotations.example\\.com/a=own)
bad=$(printf '%s\n' "$common" | awk -v RS='---' '
	/\nkind: / {
		match($0, /\nkind: [A-Za-z]+/)
		k = substr($0, RSTART + 1, RLENGTH - 1)
		if (gsub(/example.com\/a: /, "&") != 1) print k ": annotation"
		if (gsub(/team: blue/, "&") != 1) print k ": label"
	}')
if [ -n "$bad" ]; then
	echo "globalAnnotations or globalLabels are not on every resource exactly once (pod templates stay out):" >&2
	echo "$bad" >&2
	fail=1
fi
if ! printf '%s\n' "$common" | awk -v RS='---' '/\nkind: Deployment\n/ && /name: ci-podexit-controller\n/ && /example.com\/a: own/ { ok = 1 } END { exit !ok }'; then
	echo "controller.annotations does not override globalAnnotations" >&2
	fail=1
fi
# A number (whole or fractional) or boolean in a label or annotation map renders as a string, and a null map
# is an empty one.
nums=$(helm template ci "$chart" -n "$release_ns" -f "$chart/ci/fou-vpn-values.yaml" \
	--set globalLabels.num=1 --set globalAnnotations.flag=true --set-json 'globalLabels.frac=1.5' \
	--set controller.webhookAnnotations=null \
	--set controller.annotations=null --set gateway.serviceAnnotations=null) || nums=
if [ -z "$nums" ] || ! printf '%s\n' "$nums" | grep -q '^    num: "1"$' || ! printf '%s\n' "$nums" | grep -q '^    flag: "true"$' \
	|| ! printf '%s\n' "$nums" | grep -q '^    frac: "1.5"$'; then
	echo "a number or boolean in globalLabels or globalAnnotations is not rendered as a string, or a null annotation map fails" >&2
	fail=1
fi
# Helm reads a number of a values file as a float, which renders large ones as 1.6e+07.
if ! echo 'tunnel: {vxlan: {id: 16777215}}' | helm template ci "$chart" -n "$release_ns" -f "$chart/ci/vxlan-values.yaml" -f - \
	| grep -q -- '- -vxlan-id=16777215$'; then
	echo "tunnel.vxlan.id of a values file does not reach the flag as an integer" >&2
	fail=1
fi
if ! echo 'connectionLimit: 1000000' | helm template ci "$chart" -n "$release_ns" -f "$chart/ci/vxlan-values.yaml" -f - \
	| grep -q -- '- -connection-limit=1000000$'; then
	echo "connectionLimit of a values file does not reach the flag as an integer" >&2
	fail=1
fi
for bad in exit.mode=vpn exit.mode=direct tls.mode=self tls.mode=secret tls.secretName=x 'tls.caBundle=PEM' 'globalLabels.app\.kubernetes\.io/component=x'; do
	if helm template ci "$chart" -n "$release_ns" -f "$chart/ci/fou-vpn-values.yaml" --set "$bad" >/dev/null 2>&1; then
		echo "the chart accepts $bad" >&2
		fail=1
	fi
done

# The require-sidecar policy denies the CREATE of a pod without the injection in the routed
# namespaces, and is absent with requireSidecar=false or guardPolicy.enabled=false.
rs=$(helm template ci "$chart" -n "$release_ns" -f "$chart/ci/fou-vpn-values.yaml" --set 'routedNamespaces={a,b}')
if ! printf '%s\n' "$rs" | awk -v RS='---' '
	/\nkind: ValidatingAdmissionPolicy\n/ && /name: ci-podexit-require-sidecar-podexit\n/ && /operations: \[CREATE\]/ && /resources: \[pods\]/ \
		&& /failurePolicy: Fail/ && /initContainers\[0\]\.name == .podexit-client./ && /restartPolicy/ && /podexit.ruakij.github.io\/injected/ \
		&& /initContainers\[0\]\.\?volumeMounts/ && /initContainers\[0\]\.\?startupProbe/ \
		&& /object\.spec\.containers\.all/ && /shareProcessNamespace/ { p++ }
	/\nkind: ValidatingAdmissionPolicyBinding\n/ && /policyName: ci-podexit-require-sidecar-podexit\n/ && /validationActions: \[Deny\]/ \
		&& /key: kubernetes.io\/metadata.name\n *operator: In\n *values:\n *- a\n *- b\n/ { b++ }
	END { exit !(p == 1 && b == 1) }'; then
	echo "the require-sidecar policy does not render for the routed namespaces by default" >&2
	fail=1
fi
for off in guardPolicy.requireSidecar=false guardPolicy.enabled=false; do
	if helm template ci "$chart" -n "$release_ns" -f "$chart/ci/fou-vpn-values.yaml" --set "$off" | grep -q 'require-sidecar'; then
		echo "the require-sidecar policy renders with $off" >&2
		fail=1
	fi
done

# denyPrivileged=false drops the privileged container rules and sets the controller flag.
off=$(helm template ci "$chart" -n "$release_ns" -f "$chart/ci/fou-vpn-values.yaml" --set controller.denyPrivileged=false)
if printf '%s\n' "$off" | grep -qE 'ephemeralContainers|shareProcessNamespace' || ! printf '%s\n' "$off" | grep -q -- '-deny-privileged=false'; then
	echo "controller.denyPrivileged=false does not switch the privileged checks off" >&2
	fail=1
fi
if ! printf '%s\n' "$off" | grep -q 'c.image == o.image'; then
	echo "the guard policy lets the sidecar image change" >&2
	fail=1
fi

# Settings that must not render.
if helm template ci "$chart" -n "$release_ns" -f "$chart/ci/fou-vpn-values.yaml" --set routedNamespaces='{podexit}' >/dev/null 2>&1; then
	echo "the release namespace is accepted as routed" >&2
	fail=1
fi
if helm template ci "$chart" -n "$release_ns" >/dev/null 2>&1; then
	echo "the chart renders without routedNamespaces" >&2
	fail=1
fi

# The built-in gateway and controller policies allow the API server on TCP 443 and 6443:
# to cluster.apiServerCIDRs, and to the private ranges and cluster.localCIDRs while that is
# empty. The controller rule stays with evict off and tls.existingSecret set, since the
# startup check reads the cluster.
api_blocks() {
	# prints the ipBlock cidrs of the egress rule with port 6443 of the policy named $2
	printf '%s\n' "$1" | awk -v RS='---' -v name="$2" '/\nkind: NetworkPolicy\n/ && index($0, "name: " name "\n") {
		n = split($0, l, "\n"); for (i = 1; i <= n; i++) {
			if (l[i] ~ /cidr:/) { c = l[i]; sub(/.*cidr: /, "", c); sub(/}.*/, "", c); gsub(/"/, "", c); cur = cur (cur == "" ? "" : ",") c }
			if (l[i] ~ /^ +- to:/) { if (hit) print cur; cur = ""; hit = 0 }
			if (l[i] ~ /port: 6443/) hit = 1
		}
		if (hit) print cur
	}'
}
for pol in ci-podexit-gateway ci-podexit-controller; do
	set=$(helm template ci "$chart" -n "$release_ns" -f "$chart/ci/fou-vpn-values.yaml")
	if [ "$(api_blocks "$set" "$pol")" != "100.64.0.0/10" ]; then
		echo "$pol: the API server egress does not follow cluster.apiServerCIDRs" >&2
		fail=1
	fi
	# fou-vpn lists its own localCIDRs, ipip has none
	none=$(helm template ci "$chart" -n "$release_ns" -f "$chart/ci/fou-vpn-values.yaml" --set cluster.apiServerCIDRs=null)
	if [ "$(api_blocks "$none" "$pol")" != "10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,fc00::/7,100.64.0.0/10,fd42::/55,fd43::/108" ]; then
		echo "$pol: the API server egress is not the private ranges and cluster.localCIDRs without cluster.apiServerCIDRs" >&2
		fail=1
	fi
	none=$(helm template ci "$chart" -n "$release_ns" -f "$chart/ci/ipip-values.yaml" --set cluster.apiServerCIDRs=null)
	if [ "$(api_blocks "$none" "$pol")" != "10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,fc00::/7" ]; then
		echo "$pol: the API server egress is not the private ranges without cluster.apiServerCIDRs" >&2
		fail=1
	fi
done
if [ -z "$(api_blocks "$(helm template ci "$chart" -n "$release_ns" -f "$chart/ci/fou-vpn-values.yaml" --set evict.enabled=false --set tls.existingSecret=x)" ci-podexit-controller)" ]; then
	echo "the controller policy has no API server rule for the startup check" >&2
	fail=1
fi
if ! helm template ci "$chart" -n "$release_ns" -f "$chart/ci/fou-vpn-values.yaml" --set cluster.apiServerCIDRs=null --set networkPolicy.enabled=false >/dev/null 2>&1; then
	echo "the chart needs the API server CIDRs while the NetworkPolicy is off" >&2
	fail=1
fi

# The controller, and the gateway in vpn mode, read default/kubernetes while
# cluster.apiServerCIDRs is empty: a Role for these two objects in the namespace default,
# bound to the controller and, in vpn mode, to the gateway. The flag is rendered only
# otherwise.
role_count() { printf '%s\n' "$1" | grep -c -- '-apiserver$'; }
role_subjects() { printf '%s\n' "$1" | awk -v RS='---' '/\nkind: RoleBinding\n/ && /-apiserver\n/ { n = split($0, l, "\n"); for (i = 1; i <= n; i++) if (l[i] ~ /^    name: /) { s = l[i]; sub(/.*name: /, "", s); printf "%s ", s } }'; }
vpn=$(helm template ci "$chart" -n "$release_ns" -f "$chart/ci/fou-vpn-values.yaml" --set cluster.apiServerCIDRs=null)
if [ "$(role_count "$vpn")" != 3 ] || printf '%s\n' "$vpn" | grep -q -- '-api-server-cidrs'; then
	echo "the vpn release without cluster.apiServerCIDRs has no Role for default/kubernetes" >&2
	fail=1
fi
if [ "$(role_subjects "$vpn")" != "ci-podexit-controller ci-podexit-gateway " ]; then
	echo "the Role for default/kubernetes is not bound to the controller and the vpn gateway" >&2
	fail=1
fi
vpn=$(helm template ci "$chart" -n "$release_ns" -f "$chart/ci/fou-vpn-values.yaml")
if [ "$(role_count "$vpn")" != 0 ] || ! printf '%s\n' "$vpn" | grep -q -- '- -api-server-cidrs=100.64.0.0/10$'; then
	echo "cluster.apiServerCIDRs does not replace the Role and render -api-server-cidrs" >&2
	fail=1
fi
direct=$(helm template ci "$chart" -n "$release_ns" -f "$chart/ci/gue-direct-values.yaml")
if [ "$(role_count "$direct")" != 3 ] || [ "$(role_subjects "$direct")" != "ci-podexit-controller " ]; then
	echo "the direct release does not bind the Role for default/kubernetes to the controller alone" >&2
	fail=1
fi

# evict.window renders -evict-window only when set and takes only HH:MM-HH:MM.
if helm template ci "$chart" -n "$release_ns" -f "$chart/ci/fou-vpn-values.yaml" | grep -q -- '-evict-window'; then
	echo "the controller gets -evict-window without evict.window" >&2
	fail=1
fi
if ! helm template ci "$chart" -n "$release_ns" -f "$chart/ci/fou-vpn-values.yaml" --set evict.window=22:00-04:00 | grep -q -- '- -evict-window=22:00-04:00$'; then
	echo "evict.window does not render -evict-window" >&2
	fail=1
fi
for bad in 25:00-01:00 abc 01:00-02:60 1:00-2:00; do
	if helm template ci "$chart" -n "$release_ns" -f "$chart/ci/fou-vpn-values.yaml" --set "evict.window=$bad" >/dev/null 2>&1; then
		echo "evict.window=$bad is accepted" >&2
		fail=1
	fi
done

# Without cluster.dnsServers the first init container copies the nameservers of the pod
# resolv.conf into an emptyDir that the gateway reads. With it neither exists.
nodns=$(helm template ci "$chart" -n "$release_ns" -f "$chart/ci/fou-vpn-values.yaml" --set cluster.dnsServers=null)
for want in '-nameservers-file=/run/podexit/nameservers\]' '- -dns-kubernetes-file=/run/podexit/nameservers' 'name: podexit-nameservers' 'mountPath: /run/podexit}$' 'mountPath: /run/podexit, readOnly: true'; do
	if ! printf '%s\n' "$nodns" | grep -q -- "$want"; then
		echo "an empty cluster.dnsServers does not render: $want" >&2
		fail=1
	fi
done
if printf '%s\n' "$nodns" | grep -q -- '- -dns-kubernetes='; then
	echo "an empty cluster.dnsServers still renders -dns-kubernetes" >&2
	fail=1
fi
# The copy is made by the first init container, before any VPN container can run.
if ! printf '%s\n' "$nodns" | awk -v RS='---' '/\nkind: Deployment\n/ && /name: ci-podexit-gateway\n/ {
	i = index($0, "initContainers:")
	rest = substr($0, i)
	n = index(rest, "- name: ")
	first = substr(rest, n, index(substr(rest, n), "\n") - 1)
	ok = (first == "- name: sysctl" && index(rest, "-nameservers-file=") > n && index(rest, "-nameservers-file=") < index(rest, "containers:\n        - name: gateway"))
} END { exit !ok }'; then
	echo "the nameservers copy does not run in the first init container" >&2
	fail=1
fi
withdns=$(helm template ci "$chart" -n "$release_ns" -f "$chart/ci/fou-vpn-values.yaml")
if printf '%s\n' "$withdns" | grep -q -E -- 'name: podexit-nameservers|-dns-kubernetes-file|-nameservers-file'; then
	echo "cluster.dnsServers renders the nameservers copy" >&2
	fail=1
fi
if ! printf '%s\n' "$withdns" | grep -q -- '- -dns-kubernetes=10.43.0.10,fd43::a'; then
	echo "cluster.dnsServers does not render -dns-kubernetes" >&2
	fail=1
fi

# cluster.localCIDRs defaults to empty and an empty list renders as well, on the gateway
# and the controller alike.
defs=$(helm template ci "$chart" -n "$release_ns" -f "$chart/ci/ipip-values.yaml")
for empty in --set=cluster.localCIDRs=null '--set-json=cluster.localCIDRs=[]'; do
	e=$(helm template ci "$chart" -n "$release_ns" -f "$chart/ci/ipip-values.yaml" "$empty") || e=
	if [ "$(printf '%s\n' "$e" | grep -c -- '- -local-cidrs=$')" != 2 ]; then
		echo "cluster.localCIDRs ($empty) does not render empty on the gateway and the controller" >&2
		fail=1
	fi
done
if [ "$(printf '%s\n' "$defs" | grep -c -- '- -local-cidrs=$')" != 2 ]; then
	echo "cluster.localCIDRs does not default to empty on the gateway and the controller" >&2
	fail=1
fi
if ! printf '%s\n' "$defs" | grep -q -- '- -tunnel-ipv6=fdd1:f776:87a9::/64$' || ! printf '%s\n' "$defs" | grep -q -- '- -tunnel-ipv4=198.18.0.0/15$'; then
	echo "the default tunnel prefixes are not 198.18.0.0/15 and fdd1:f776:87a9::/64" >&2
	fail=1
fi

# The exit mode follows the VPN containers of the gateway pod: extraContainers, or a native
# sidecar (restartPolicy Always) in extraInitContainers. exit.mode is removed.
exitmode() {
	helm template ci "$chart" -n "$release_ns" "$@" | awk -v RS='---' '/\nkind: Deployment\n/ && /name: ci-podexit-gateway\n/' | grep -o -- '- -exit=[a-z]*'
}
if [ "$(exitmode -f "$chart/ci/fou-vpn-values.yaml")" != '- -exit=vpn' ] || [ "$(exitmode -f "$chart/ci/vxlan-values.yaml")" != '- -exit=vpn' ]; then
	echo "a gateway with extraContainers is not in vpn mode" >&2
	fail=1
fi
if [ "$(exitmode -f "$chart/ci/ipip-values.yaml")" != '- -exit=direct' ] || [ "$(exitmode -f "$chart/ci/gue-direct-values.yaml")" != '- -exit=direct' ]; then
	echo "a gateway without a VPN container is not in direct mode" >&2
	fail=1
fi
if [ "$(exitmode -f "$chart/ci/ipip-values.yaml" --set-json 'gateway.extraInitContainers=[{"name":"vpn","image":"x","restartPolicy":"Always"}]')" != '- -exit=vpn' ]; then
	echo "a native sidecar in gateway.extraInitContainers does not put the gateway in vpn mode" >&2
	fail=1
fi
if [ "$(exitmode -f "$chart/ci/ipip-values.yaml" --set-json 'gateway.extraInitContainers=[{"name":"setup","image":"x"}]')" != '- -exit=direct' ]; then
	echo "a plain init container puts the gateway in vpn mode" >&2
	fail=1
fi
# Direct mode: no VPN flags, the gateway egress is open (eth0 is the exit).
dir=$(helm template ci "$chart" -n "$release_ns" -f "$chart/ci/ipip-values.yaml")
if printf '%s\n' "$dir" | grep -q -E -- '- -vpn-interface='; then
	echo "direct mode renders VPN flags" >&2
	fail=1
fi
if ! printf '%s\n' "$dir" | awk -v RS='---' '/\nkind: NetworkPolicy\n/ && /name: ci-podexit-gateway\n/ && /\n  - \{\}\n/ { ok = 1 } END { exit !ok }'; then
	echo "direct mode: the gateway NetworkPolicy has no open egress rule" >&2
	fail=1
fi
vpn=$(helm template ci "$chart" -n "$release_ns" -f "$chart/ci/fou-vpn-values.yaml")
if printf '%s\n' "$vpn" | awk -v RS='---' '/\nkind: NetworkPolicy\n/ && /name: ci-podexit-gateway\n/ && /\n  - \{\}\n/ { bad = 1 } END { exit !bad }' || ! printf '%s\n' "$vpn" | grep -q -- '- -vpn-interface=wg0'; then
	echo "vpn mode: open gateway egress or no VPN flags" >&2
	fail=1
fi
# The gluetun sidecar: off by default, and when on it sets the exit interface, the firewall
# off, NET_ADMIN and the tun device, and an entry of the user env replaces the chart entry.
gateway_deploy() {
	helm template ci "$chart" -n "$release_ns" "$@" | awk -v RS='---' '/\nkind: Deployment\n/ && /name: ci-podexit-gateway\n/'
}
if gateway_deploy -f "$chart/ci/ipip-values.yaml" | grep -q 'name: gluetun'; then
	echo "the gluetun container is rendered by default" >&2
	fail=1
fi
glue=$(gateway_deploy -f "$chart/ci/gluetun-values.yaml")
for want in 'name: gluetun' 'image: "ghcr.io/qdm12/gluetun:v3' '- -exit=vpn' '- -vpn-interface=wg0' 'name: VPN_INTERFACE' 'value: wg0' 'name: FIREWALL_ENABLED_DISABLING_IT_SHOOTS_YOU_IN_YOUR_FOOT' 'value: "off"' 'name: WIREGUARD_MTU' 'value: "1380"' 'add: \[NET_ADMIN\]' 'allowPrivilegeEscalation: false' 'name: gluetun-config' 'name: gluetun$'; do
	if ! printf '%s\n' "$glue" | grep -q -- "$want"; then
		echo "gluetun deployment lacks: $want" >&2
		fail=1
	fi
done
glue=$(gateway_deploy -f "$chart/ci/gluetun-values.yaml" --set exit.vpn.gluetun.env.FIREWALL_ENABLED_DISABLING_IT_SHOOTS_YOU_IN_YOUR_FOOT=on)
if [ "$(printf '%s\n' "$glue" | grep -c 'name: FIREWALL_ENABLED_DISABLING_IT_SHOOTS_YOU_IN_YOUR_FOOT')" != 1 ] || ! printf '%s\n' "$glue" | grep -A1 'name: FIREWALL_ENABLED_DISABLING_IT_SHOOTS_YOU_IN_YOUR_FOOT' | grep -q 'value: "on"'; then
	echo "a user env entry does not replace the chart entry of gluetun" >&2
	fail=1
fi
glue=$(gateway_deploy -f "$chart/ci/gluetun-values.yaml" --set-json 'exit.vpn.gluetun.env=[{"name":"X","valueFrom":{"secretKeyRef":{"name":"s","key":"k"}}}]')
if ! printf '%s\n' "$glue" | grep -q 'secretKeyRef' || ! printf '%s\n' "$glue" | grep -q 'name: VPN_INTERFACE'; then
	echo "a gluetun env list is not passed through with the chart entries" >&2
	fail=1
fi
# The default gateway NetworkPolicy has no egress to the internet, in vpn mode with gluetun too.
if printf '%s\n' "$(helm template ci "$chart" -n "$release_ns" -f "$chart/ci/gluetun-values.yaml")" | awk -v RS='---' '/\nkind: NetworkPolicy\n/ && /name: ci-podexit-gateway\n/ && /\n  - \{\}\n/ { bad = 1 } END { exit !bad }'; then
	echo "vpn mode with gluetun: the gateway NetworkPolicy has an open egress rule" >&2
	fail=1
fi
if helm template ci "$chart" -n "$release_ns" -f "$chart/ci/ipip-values.yaml" --set exit.vpn.interface=wg0 >/dev/null 2>&1; then
	echo "exit.vpn.interface is accepted without a VPN container" >&2
	fail=1
fi
if helm template ci "$chart" -n "$release_ns" -f "$chart/ci/ipip-values.yaml" --set 'forwardAllow={vpn/qbittorrent=tcp/6517}' >/dev/null 2>&1; then
	echo "forwardAllow is accepted without a VPN container" >&2
	fail=1
fi
if ! helm template ci "$chart" -n "$release_ns" -f "$chart/ci/fou-vpn-values.yaml" --set exit.vpn.interface=wg1 >/dev/null 2>&1; then
	echo "exit.vpn.interface is refused with a VPN container" >&2
	fail=1
fi
# The minimal install: routedNamespaces and cluster.podCIDRIPv4. Direct mode, the resolver of
# the gateway pod for the cluster DNS and the upstream, no local networks and the API server
# egress to the private ranges.
min=$(helm template ci "$chart" -n "$release_ns" --set 'routedNamespaces={vpn}' --set cluster.podCIDRIPv4=10.244.0.0/16) || min=
for want in '- -exit=direct' '- -dns-kubernetes-file=/run/podexit/nameservers' '- -local-cidrs=$'; do
	if ! printf '%s\n' "$min" | grep -q -- "$want"; then
		echo "the minimal install does not render: $want" >&2
		fail=1
	fi
done
if printf '%s\n' "$min" | grep -q -- '- -dns-upstream='; then
	echo "the minimal install renders -dns-upstream" >&2
	fail=1
fi

# The tested versions in README.md are the ones that test/e2e and the CI pin.
e2e=test/e2e/e2e_test.go
pin() { sed -n "s/^[[:space:]]*$1 *= *\"v\{0,1\}\(.*\)\"/\1/p" "$e2e"; }
node=$(pin kindNode)
k8s=${node##*:v}
kind=$(sed -n 's/^ *version: v\(0\.[0-9.]*\)$/\1/p' .github/workflows/ci.yaml)
for v in "Kubernetes ${k8s%.*}" "kind $kind" "Cilium $(pin ciliumVer)" "Calico $(pin calicoVer)" \
	"flannel $(pin flannelVer)" "kube-router $(pin kubeRouterVer)"; do
	if ! tr '\n' ' ' <README.md | grep -qF -- "$v"; then
		echo "README.md does not name $v, the pins are in $e2e and ci.yaml" >&2
		fail=1
	fi
done

exit $fail
