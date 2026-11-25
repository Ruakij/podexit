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
	if ! awk -v RS='---' '/kind: ServiceAccount/ && /podexit-controller/ && /automountServiceAccountToken: true/ { ok = 1 } END { exit !ok }' "$out"; then
		echo "$f: the controller ServiceAccount does not mount its token" >&2
		fail=1
	fi
	if ! grep -q 'failurePolicy: Fail' "$out" || ! grep -q 'reinvocationPolicy: IfNeeded' "$out"; then
		echo "$f: the webhook is not failurePolicy Fail with reinvocation" >&2
		fail=1
	fi
	if ! awk -v RS='---' '/kind: Role\n/ && /resources: \[services\]/ && /resourceNames: \[ci-podexit-gateway\]/ && /verbs: \[get, list, watch\]/ { ok = 1 } END { exit !ok }' "$out"; then
		echo "$f: the Role on the control Service is missing or not limited by name" >&2
		fail=1
	fi
	if ! awk -v RS='---' '/kind: Service\n/ && /type: ClusterIP/ && /protocol: TCP/ && !/clusterIP: None/ { ok = 1 } END { exit !ok }' "$out"; then
		echo "$f: the control Service is not a ClusterIP Service on TCP" >&2
		fail=1
	fi
	if grep -q -- ' - -gateway=' "$out"; then
		echo "$f: the DNS based gateway lookup flag is rendered" >&2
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
if grep -q 'ephemeralContainers' <<<"$off" || ! grep -q -- '-deny-privileged=false' <<<"$off"; then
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

exit $fail
