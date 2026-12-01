# Webhook certificate

How the controller keeps the serving certificate of its webhook while `tls.existingSecret`
is empty. A set `tls.existingSecret` is described in the
[README](../README.md#webhook-certificate).

## Contents
- [Secret and renewal](#secret-and-renewal)
- [CA bundle](#ca-bundle)
- [GitOps](#gitops)
- [Lifecycle of the Secret](#lifecycle-of-the-secret)
- [Removing a leaked CA](#removing-a-leaked-ca)
- [Access](#access)

## Secret and renewal

The chart renders the Secret `<fullname>-controller-self-tls` in the release namespace:
type `Opaque`, the label `podexit.ruakij.github.io/managed-by: podexit-controller` and no
data. Every controller replica fills it with a self-signed ECDSA CA (`ca.crt`, `ca.key`,
10 years) and a serving certificate for the controller Service (`tls.crt`, `tls.key`,
1 year). Each is renewed after two thirds of its lifetime, so the certificate after eight
months and the CA after about six and a half years. The replicas check the Secret every
minute, serve the certificate from memory and need no restart for a renewal. A failed
check is retried after 3 seconds, with the wait doubling up to the minute. The controller
works only on a Secret that carries its label and fails the check for another one.

## CA bundle

The CA is written into the `caBundle` of the MutatingWebhookConfiguration, and written
back if something overwrites it. The bundle holds the CA that signs first, then a pending
one, then earlier CAs that have not expired. A CA that the webhooks trust at the moment
stays in it until it expires.

A CA that is due is renewed in two steps. The first step publishes the next CA in the
Secret (`ca-next.crt`, `ca-next.key`, `ca-next.published`) and in the `caBundle`. The next
CA signs after it has been published for a check interval. A replica serves a certificate
only after the `caBundle` of every webhook holds its issuer, and it is not ready before,
so the API server can always verify what a replica serves.

## GitOps

The chart renders no `caBundle` and no data in the Secret. A tool that diffs only the
fields of the desired manifest shows no difference, so ArgoCD needs no
`ignoreDifferences`. A setup that shows a difference anyway ignores the field on the
Application:

```yaml
ignoreDifferences:
  - group: admissionregistration.k8s.io
    kind: MutatingWebhookConfiguration
    jqPathExpressions:
      - .webhooks[].clientConfig.caBundle
```

## Lifecycle of the Secret

The Secret belongs to the release, so `helm uninstall` and an ArgoCD prune delete it, and
the next install starts with a new CA. `helm upgrade` leaves its data alone. If the Secret
is deleted by hand, a replica that serves its certificate keeps serving it. The checks
fail and are logged until the chart creates the Secret again, and the controller never
creates it. A new CA then keeps the CAs that the `caBundle` holds, so certificates that
replicas still serve stay trusted.

## Removing a leaked CA

A CA that leaked, or a leftover one, stays in the `caBundle` until it expires, because a
new bundle keeps every CA that the webhooks trust. To remove it, empty the data of the
Secret and clear the `caBundle` in one step:

```sh
kubectl -n <namespace> patch secret <fullname>-controller-self-tls --type=json \
  -p '[{"op":"remove","path":"/data"}]'
kubectl patch mutatingwebhookconfiguration <fullname>-controller-<namespace> --type=json \
  -p '[{"op":"remove","path":"/webhooks/0/clientConfig/caBundle"}]'
```

The replicas keep serving their certificate from memory, which no `caBundle` trusts any
more. The webhook fails until the next check, within a minute, creates a new CA and
certificate, writes the new CA and serves the new certificate. A check that runs between
the two commands copies the leaked CA from the `caBundle` back, and the commands then run
again. Deleting the Secret and letting the chart render it again works the same way.

## Access

The controller reaches the API server for this, so its NetworkPolicy allows the API server
ports to `cluster.apiServerCIDRs`, or to the private ranges and `cluster.localCIDRs` while
that is empty. The API server is reached for the startup overlap check as well, which runs
with `tls.existingSecret` too.

The RBAC is a Role in the release namespace with `get` and `update` on that one Secret by
name, and a ClusterRole with `get` and `patch` on the one MutatingWebhookConfiguration by
name. RBAC cannot limit which fields an update changes, so a ValidatingAdmissionPolicy
bound to the controller service account allows an update of the MutatingWebhookConfiguration
only if everything except `webhooks[*].clientConfig.caBundle` stays the same.
