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

	if grep -q '^kind: ClusterRole' "$out"; then
		echo "$f: renders a ClusterRole, the gateway RBAC is namespaced" >&2
		fail=1
	fi
	# The controller mounts its token only while it evicts.
	want=false
	awk -v RS='---' '/kind: Role/ && /pods\/eviction/ { ok = 1 } END { exit !ok }' "$out" && want=true
	if ! awk -v RS='---' -v want="$want" '/kind: ServiceAccount/ && /podexit-controller/ && index($0, "automountServiceAccountToken: " want) { ok = 1 } END { exit !ok }' "$out"; then
		echo "$f: the controller ServiceAccount token mount does not follow evict.enabled ($want)" >&2
		fail=1
	fi
	if ! grep -q 'failurePolicy: Fail' "$out" || ! grep -q 'reinvocationPolicy: IfNeeded' "$out"; then
		echo "$f: the webhook is not failurePolicy Fail with reinvocation" >&2
		fail=1
	fi
	if grep -q 'resources: \[services\]' "$out"; then
		echo "$f: a Role reads Services, the gateway Service is found by DNS" >&2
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
	if grep -q -- ' - -\(gateway\|webhook-url\|webhook-ca\|keepalive-misses\|vpn-mtu\)=' "$out"; then
		echo "$f: a removed flag is rendered" >&2
		fail=1
	fi
	# The gateway and the controller get the same shared flags.
	shared='^ +- -(gateway-service|image|local-cidrs|pod-cidr-ipv4|tunnel-[a-z0-9-]+|fou-port-ipv[46]|gue-port|vxlan-[a-z]+|routed-namespaces|v)='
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

# denyPrivileged=false drops the ephemeral container rule and sets the controller flag.
off=$(helm template ci "$chart" -n "$release_ns" -f "$chart/ci/fou-vpn-values.yaml" --set controller.denyPrivileged=false)
if printf '%s\n' "$off" | grep -q 'ephemeralContainers' || ! printf '%s\n' "$off" | grep -q -- '-deny-privileged=false'; then
	echo "controller.denyPrivileged=false does not switch the privileged checks off" >&2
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

# The built-in gateway and controller policies without an API server rule would cut the
# pod watch, the eviction and the leader lease.
for extra in "" "--set evict.enabled=false"; do
	# shellcheck disable=SC2086
	if helm template ci "$chart" -n "$release_ns" -f "$chart/ci/fou-vpn-values.yaml" --set cluster.apiServerCIDRs=null $extra >/dev/null 2>&1; then
		echo "a built-in NetworkPolicy renders without API server egress (${extra:-evict on})" >&2
		fail=1
	fi
done
if ! helm template ci "$chart" -n "$release_ns" -f "$chart/ci/fou-vpn-values.yaml" --set cluster.apiServerCIDRs=null --set networkPolicy.enabled=false >/dev/null 2>&1; then
	echo "the chart needs the API server CIDRs while the NetworkPolicy is off" >&2
	fail=1
fi

exit $fail
