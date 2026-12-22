{{- define "podexit.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "podexit.fullname" -}}
{{- if .Values.fullnameOverride -}}
{{- .Values.fullnameOverride | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- $name := include "podexit.name" . -}}
{{- if contains $name .Release.Name -}}
{{- .Release.Name | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- printf "%s-%s" .Release.Name $name | trunc 63 | trimSuffix "-" -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{- /* The labels of every resource: globalLabels, overridden by the chart labels. */ -}}
{{- define "podexit.labels" -}}
{{- $own := dict
  "helm.sh/chart" (printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-")
  "app.kubernetes.io/name" (include "podexit.name" .)
  "app.kubernetes.io/instance" .Release.Name
  "app.kubernetes.io/version" .Chart.AppVersion
  "app.kubernetes.io/managed-by" .Release.Service -}}
{{- include "podexit.strings" (mergeOverwrite (dict) (default (dict) .Values.globalLabels) $own) -}}
{{- end -}}

{{- /*
A map as YAML with every value a string, as labels and annotations need: a value
written as 1 or true in values.yaml would otherwise render as a number or a boolean.
*/ -}}
{{- define "podexit.strings" -}}
{{- $out := dict -}}
{{- range $k, $v := . -}}
{{- if and (kindIs "float64" $v) (eq $v (floor $v)) -}}{{- $v = printf "%.0f" $v -}}{{- end -}}
{{- $_ := set $out $k (toString $v) -}}
{{- end -}}
{{- toYaml $out -}}
{{- end -}}

{{- /*
The annotations of one resource: globalAnnotations, overridden by the annotations of
the resource. Prints nothing if there are none. Call with (list $) or (list $ extra).
*/ -}}
{{- define "podexit.annotations" -}}
{{- $root := index . 0 -}}
{{- $extra := dict -}}
{{- if gt (len .) 1 -}}{{- $extra = default (dict) (index . 1) -}}{{- end -}}
{{- $all := mergeOverwrite (dict) (default (dict) $root.Values.globalAnnotations) $extra -}}
{{- if $all -}}{{- include "podexit.strings" $all -}}{{- end -}}
{{- end -}}

{{- /* Selector labels of one component: gateway or controller. Call with (list $ "gateway"). */ -}}
{{- define "podexit.selectorLabels" -}}
app.kubernetes.io/name: {{ include "podexit.name" (index . 0) }}
app.kubernetes.io/instance: {{ (index . 0).Release.Name }}
app.kubernetes.io/component: {{ index . 1 }}
{{- end -}}

{{- define "podexit.image" -}}
{{- $tag := default .Chart.AppVersion .Values.image.tag -}}
{{- if .Values.image.digest -}}
{{- printf "%s:%s@%s" .Values.image.repository $tag .Values.image.digest -}}
{{- else -}}
{{- printf "%s:%s" .Values.image.repository $tag -}}
{{- end -}}
{{- end -}}

{{- define "podexit.gatewayName" -}}
{{- printf "%s-gateway" (include "podexit.fullname" .) | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "podexit.controllerName" -}}
{{- printf "%s-controller" (include "podexit.fullname" .) | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- /*
The webhook serving certificate secret. Without tls.existingSecret the controller owns
it under a name of its own, so a Secret of tls.existingSecret is never read or
overwritten.
*/ -}}
{{- define "podexit.tlsSecret" -}}
{{- if .Values.tls.existingSecret -}}
{{- .Values.tls.existingSecret -}}
{{- else -}}
{{- printf "%s-self-tls" (include "podexit.controllerName" .) -}}
{{- end -}}
{{- end -}}

{{- /* The MutatingWebhookConfiguration is cluster-scoped, so its name carries the namespace. */ -}}
{{- define "podexit.webhookName" -}}
{{- printf "%s-%s" (include "podexit.controllerName" .) .Release.Namespace -}}
{{- end -}}

{{- /* The names of the controller Service that the serving certificate covers, as a JSON list. */ -}}
{{- define "podexit.webhookDNSNames" -}}
{{- $svc := include "podexit.controllerName" . -}}
{{- $ns := .Release.Namespace -}}
{{- toJson (list $svc (printf "%s.%s" $svc $ns) (printf "%s.%s.svc" $svc $ns) (printf "%s.%s.svc.%s" $svc $ns .Values.cluster.domain)) -}}
{{- end -}}

{{- /*
The networks the built-in NetworkPolicies allow on the API server ports, as a JSON list:
cluster.apiServerCIDRs, else the private ranges and cluster.localCIDRs. An ipBlock rule
matches the endpoint of the API server, which lies in the node network, so the fallback
covers a private node network without a value.
*/ -}}
{{- define "podexit.apiServerCIDRs" -}}
{{- if .Values.cluster.apiServerCIDRs -}}
{{- toJson .Values.cluster.apiServerCIDRs -}}
{{- else -}}
{{- toJson (uniq (concat (list "10.0.0.0/8" "172.16.0.0/12" "192.168.0.0/16" "fc00::/7") (.Values.cluster.localCIDRs | default list))) -}}
{{- end -}}
{{- end -}}

{{- /*
The Role in the namespace default that reads the API server addresses, and the
ClusterRole of the controller, are cluster-scoped by their place, so their names carry
the release namespace.
*/ -}}
{{- define "podexit.apiServerRoleName" -}}
{{- printf "%s-%s-apiserver" (include "podexit.gatewayName" .) .Release.Namespace -}}
{{- end -}}

{{- define "podexit.clusterRoleName" -}}
{{- printf "%s-%s-cluster" (include "podexit.controllerName" .) .Release.Namespace -}}
{{- end -}}

{{- /*
The exit mode of the gateway: vpn while a VPN client container runs in the gateway pod
(exit.vpn.gluetun, gateway.extraContainers, or a native sidecar, an init container with restartPolicy
Always, in gateway.extraInitContainers), direct otherwise.
*/ -}}
{{- define "podexit.exitMode" -}}
{{- $vpn := or .Values.exit.vpn.gluetun.enabled (not (empty .Values.gateway.extraContainers)) -}}
{{- range .Values.gateway.extraInitContainers -}}
{{- if eq (toString (get . "restartPolicy")) "Always" -}}{{- $vpn = true -}}{{- end -}}
{{- end -}}
{{- ternary "vpn" "direct" $vpn -}}
{{- end -}}

{{- /*
The env of the gluetun container as a JSON array: the values podexit depends on, then
exit.vpn.gluetun.env (a map or a list of EnvVar). An entry of the user env replaces the
chart entry of the same name.
*/ -}}
{{- define "podexit.gluetunEnv" -}}
{{- $g := .Values.exit.vpn.gluetun -}}
{{- $user := list -}}
{{- if kindIs "map" $g.env -}}
{{- range $k := keys $g.env | sortAlpha -}}
{{- $v := get $g.env $k -}}
{{- if and (kindIs "float64" $v) (eq (floor $v) $v) -}}{{- $v = int64 $v -}}{{- end -}}
{{- $user = append $user (dict "name" $k "value" (toString $v)) -}}
{{- end -}}
{{- else -}}
{{- $user = $g.env | default list -}}
{{- end -}}
{{- $names := list -}}
{{- range $e := $user -}}{{- $names = append $names $e.name -}}{{- end -}}
{{- $out := list -}}
{{- range $e := list (dict "name" "VPN_INTERFACE" "value" (toString .Values.exit.vpn.interface)) (dict "name" "FIREWALL_ENABLED_DISABLING_IT_SHOOTS_YOU_IN_YOUR_FOOT" "value" "off") -}}
{{- if not (has $e.name $names) -}}{{- $out = append $out $e -}}{{- end -}}
{{- end -}}
{{- toJson (concat $out $user) -}}
{{- end -}}

{{- /* Checks that apply to the whole release. */ -}}
{{- define "podexit.validate" -}}
{{- if not .Values.routedNamespaces -}}
{{- fail "routedNamespaces is required: the namespaces whose pods are routed through the gateway" -}}
{{- end -}}
{{- if has .Release.Namespace .Values.routedNamespaces -}}
{{- fail (printf "the release namespace %s must not be in routedNamespaces: the webhook runs there, and failurePolicy Fail would block its own pods" .Release.Namespace) -}}
{{- end -}}
{{- if or (hasKey .Values.tls "mode") (hasKey .Values.tls "secretName") -}}
{{- fail "tls.mode and tls.secretName are replaced by tls.existingSecret: set it to the name of a Secret with the certificate, or leave it empty for the self-managed one" -}}
{{- end -}}
{{- if and .Values.tls.caBundle (not .Values.tls.existingSecret) -}}
{{- fail "tls.caBundle needs tls.existingSecret: without it the controller writes the caBundle" -}}
{{- end -}}
{{- if hasKey (default (dict) .Values.globalLabels) "app.kubernetes.io/component" -}}
{{- fail "globalLabels must not set app.kubernetes.io/component, the chart sets it per component" -}}
{{- end -}}
{{- if hasKey .Values.exit "mode" -}}
{{- fail "exit.mode is removed: the chart runs the gateway in vpn mode with gateway.extraContainers (or a native sidecar in gateway.extraInitContainers) and in direct mode without. Remove exit.mode" -}}
{{- end -}}
{{- if eq (include "podexit.exitMode" .) "direct" -}}
{{- if ne (toString .Values.exit.vpn.interface) "tun0" -}}
{{- fail "exit.vpn.interface needs a VPN container: add exit.vpn.gluetun.enabled or gateway.extraContainers, or remove it for the direct exit" -}}
{{- end -}}
{{- if .Values.forwardAllow -}}
{{- fail "forwardAllow opens inbound forwards from the VPN interface and needs a VPN container: add exit.vpn.gluetun.enabled or gateway.extraContainers, or remove it for the direct exit" -}}
{{- end -}}
{{- end -}}
{{- if not (has .Values.tunnel.driver (list "fou" "gue" "ipip" "vxlan")) -}}
{{- fail (printf "tunnel.driver must be fou, gue, ipip or vxlan, got %q" .Values.tunnel.driver) -}}
{{- end -}}
{{- if and .Values.evict.window (not (regexMatch "^([01][0-9]|2[0-3]):[0-5][0-9]-([01][0-9]|2[0-3]):[0-5][0-9]$" (toString .Values.evict.window))) -}}
{{- fail (printf "evict.window must be HH:MM-HH:MM in UTC, got %q" .Values.evict.window) -}}
{{- end -}}
{{- if and .Values.tunnel.ipv4 (not .Values.cluster.podCIDRIPv4) -}}
{{- fail "cluster.podCIDRIPv4 is required while tunnel.ipv4 is set" -}}
{{- end -}}
{{- if and (eq .Values.tunnel.outerFamily "ipv4") (not .Values.cluster.podCIDRIPv4) -}}
{{- fail "cluster.podCIDRIPv4 is required while tunnel.outerFamily is ipv4" -}}
{{- end -}}
{{- if and (eq .Values.tunnel.outerFamily "ipv6") (not .Values.cluster.podCIDRIPv6) -}}
{{- fail "cluster.podCIDRIPv6 is required while tunnel.outerFamily is ipv6" -}}
{{- end -}}
{{- end -}}

{{- /*
The flags the gateway and the controller share. The controller renders them into the
sidecar, and both hash the same parsed values with the version into the configDigest,
so a difference between the two shows in /v1/config and keeps the controller unready.
The gateway Service is named by its FQDN, so the controller resolves it through the
cluster DNS.
*/ -}}
{{- define "podexit.sharedArgs" -}}
- -gateway-service={{ include "podexit.gatewayName" . }}.{{ .Release.Namespace }}.svc.{{ .Values.cluster.domain }}
- -image={{ include "podexit.image" . }}
- -cluster-domain={{ .Values.cluster.domain }}
- -local-cidrs={{ join "," .Values.cluster.localCIDRs }}
- -pod-cidr-ipv4={{ .Values.cluster.podCIDRIPv4 }}
- -pod-cidr-ipv6={{ .Values.cluster.podCIDRIPv6 }}
- -tunnel-ipv4={{ .Values.tunnel.ipv4 }}
- -tunnel-ipv6={{ .Values.tunnel.ipv6 }}
- -tunnel-driver={{ .Values.tunnel.driver }}
- -tunnel-outer-family={{ .Values.tunnel.outerFamily }}
- -fou-port-ipv4={{ .Values.tunnel.fou.portIPv4 }}
- -fou-port-ipv6={{ .Values.tunnel.fou.portIPv6 }}
- -gue-port={{ .Values.tunnel.gue.port }}
- -vxlan-port={{ .Values.tunnel.vxlan.port }}
- -vxlan-id={{ .Values.tunnel.vxlan.id | int64 }}
- -tunnel-mtu={{ .Values.tunnel.mtu }}
- -tunnel-timeout={{ .Values.tunnel.timeout }}
- -routed-namespaces={{ join "," .Values.routedNamespaces }}
- -v={{ .Values.logLevel }}
{{- end -}}

{{- /*
The UDP ports a client reaches on the gateway for the configured driver, as a JSON
list of protocol and port, without the control port. ipip has none.
*/ -}}
{{- define "podexit.tunnelPorts" -}}
{{- $ports := list -}}
{{- $t := .Values.tunnel -}}
{{- if eq $t.driver "fou" -}}
{{- if $t.ipv4 -}}{{- $ports = append $ports (dict "protocol" "UDP" "port" $t.fou.portIPv4) -}}{{- end -}}
{{- if $t.ipv6 -}}{{- $ports = append $ports (dict "protocol" "UDP" "port" $t.fou.portIPv6) -}}{{- end -}}
{{- else if eq $t.driver "gue" -}}
{{- $ports = append $ports (dict "protocol" "UDP" "port" $t.gue.port) -}}
{{- else if eq $t.driver "vxlan" -}}
{{- $ports = append $ports (dict "protocol" "UDP" "port" $t.vxlan.port) -}}
{{- end -}}
{{- toJson $ports -}}
{{- end -}}

{{- /*
The Nth tunnel port of the driver for the default networkPolicy.clients: the port,
"" past the last one, and "any" for ipip, which has no ports and needs a rule that
names none. Call with (list $ N).
*/ -}}
{{- define "podexit.clientPort" -}}
{{- $root := index . 0 -}}
{{- $ports := include "podexit.tunnelPorts" $root | fromJsonArray -}}
{{- if eq $root.Values.tunnel.driver "ipip" -}}
any
{{- else if lt (index . 1) (len $ports) -}}
{{- (index $ports (index . 1)).port -}}
{{- end -}}
{{- end -}}

{{- /*
The Nth UDP port range that skips the tunnel ports of the driver, for the ingress
rule of the default networkPolicy.clients. The ranges are 1-65535 minus the tunnel
ports, so up to three for two ports and one for ipip. Prints the "port" or "endPort"
of the range, "" past the last range. Call with (list $ N "port"|"endPort").
*/ -}}
{{- define "podexit.clientRange" -}}
{{- $root := index . 0 -}}
{{- $nums := list -}}
{{- range $p := include "podexit.tunnelPorts" $root | fromJsonArray -}}
{{- $nums = append $nums (int $p.port) -}}
{{- end -}}
{{- if and (eq (len $nums) 2) (gt (index $nums 0) (index $nums 1)) -}}
{{- $nums = list (index $nums 1) (index $nums 0) -}}
{{- end -}}
{{- $ranges := list -}}
{{- $start := 1 -}}
{{- range $p := $nums -}}
{{- if gt $p $start -}}{{- $ranges = append $ranges (list $start (sub $p 1)) -}}{{- end -}}
{{- $start = add $p 1 -}}
{{- end -}}
{{- if le $start 65535 -}}{{- $ranges = append $ranges (list $start 65535) -}}{{- end -}}
{{- if lt (index . 1) (len $ranges) -}}
{{- $r := index $ranges (index . 1) -}}
{{- if eq (index . 2) "port" -}}{{- index $r 0 -}}{{- else -}}{{- index $r 1 -}}{{- end -}}
{{- end -}}
{{- end -}}

{{- /*
The peers of the routed namespaces for the default networkPolicy.gateway, as a JSON array
for a "json:" item.
*/ -}}
{{- define "podexit.routedPeers" -}}
{{- $peers := list -}}
{{- range $ns := .Values.routedNamespaces -}}
{{- $peers = append $peers (dict "namespaceSelector" (dict "matchLabels" (dict "kubernetes.io/metadata.name" $ns))) -}}
{{- end -}}
{{- toJson $peers -}}
{{- end -}}

{{- /* The API server peers (cluster.apiServerCIDRs) as a JSON array for a "json:" item. */ -}}
{{- define "podexit.apiServerPeers" -}}
{{- $peers := list -}}
{{- range $cidr := include "podexit.apiServerCIDRs" . | fromJsonArray -}}
{{- $peers = append $peers (dict "ipBlock" (dict "cidr" $cidr)) -}}
{{- end -}}
{{- toJson $peers -}}
{{- end -}}

{{- /*
The open egress rule of the direct exit for the default networkPolicy.gateway, as a JSON
array for a "json:" item: in direct mode the gateway eth0 is the exit, so it needs any
destination. Empty in vpn mode.
*/ -}}
{{- define "podexit.directEgress" -}}
{{- ternary "[{}]" "[]" (eq (include "podexit.exitMode" .) "direct") -}}
{{- end -}}

{{- /*
Replaces every item that is a string "json:" plus a JSON array by the items of the array,
so a tpl-rendered list can have a variable length. Returns the list as JSON.
*/ -}}
{{- define "podexit.splice" -}}
{{- $out := list -}}
{{- range $item := . -}}
{{- if and (kindIs "string" $item) (hasPrefix "json:" $item) -}}
{{- $out = concat $out (trimPrefix "json:" $item | fromJsonArray) -}}
{{- else -}}
{{- $out = append $out $item -}}
{{- end -}}
{{- end -}}
{{- toJson $out -}}
{{- end -}}

{{- /*
Renders a NetworkPolicy spec from the values. The spec goes through tpl, so it can
use the release and the values. A template in YAML has to be quoted, so it yields a
string: every all-digit port and endPort becomes an integer again, a port that
renders empty is dropped, and a port that renders "any" removes the ports of its
rule. An item of ingress, egress, from or to that is the string "json:" plus a JSON array
is replaced by the items of the array. A rule whose from or to list ends up empty is
dropped, since an empty list matches every peer. Call with (list $ spec).
*/ -}}
{{- define "podexit.policySpec" -}}
{{- $root := index . 0 -}}
{{- $spec := tpl (toYaml (index . 1)) $root | fromYaml -}}
{{- if hasKey $spec "Error" -}}
{{- fail (printf "networkPolicy spec does not render to YAML: %s" $spec.Error) -}}
{{- end -}}
{{- range $dir := list "ingress" "egress" -}}
{{- if hasKey $spec $dir -}}
{{- $rules := list -}}
{{- range $rule := include "podexit.splice" (get $spec $dir) | fromJsonArray -}}
{{- $keep := true -}}
{{- range $side := list "from" "to" -}}
{{- if and (kindIs "map" $rule) (hasKey $rule $side) -}}
{{- $peers := include "podexit.splice" (get $rule $side) | fromJsonArray -}}
{{- if and (not $peers) (get $rule $side) -}}{{- $keep = false -}}{{- end -}}
{{- $_ := set $rule $side $peers -}}
{{- end -}}
{{- end -}}
{{- if hasKey $rule "ports" -}}
{{- $ports := list -}}
{{- $any := false -}}
{{- range $p := $rule.ports -}}
{{- $s := toString (get $p "port") -}}
{{- if eq $s "any" -}}
{{- $any = true -}}
{{- else if and (hasKey $p "port") (or (eq $s "") (eq $s "<nil>")) -}}
{{- /* dropped */ -}}
{{- else -}}
{{- range $k := list "port" "endPort" -}}
{{- if and (hasKey $p $k) (regexMatch "^[0-9]+$" (toString (get $p $k))) -}}
{{- $_ := set $p $k (int (toString (get $p $k))) -}}
{{- end -}}
{{- end -}}
{{- $ports = append $ports $p -}}
{{- end -}}
{{- end -}}
{{- if $any -}}
{{- $_ := unset $rule "ports" -}}
{{- else if $ports -}}
{{- $_ := set $rule "ports" $ports -}}
{{- else -}}
{{- $keep = false -}}
{{- end -}}
{{- end -}}
{{- if $keep -}}{{- $rules = append $rules $rule -}}{{- end -}}
{{- end -}}
{{- $_ := set $spec $dir $rules -}}
{{- end -}}
{{- end -}}
{{- toYaml $spec -}}
{{- end -}}
