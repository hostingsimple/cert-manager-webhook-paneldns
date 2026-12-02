# cert-manager DNS-01 webhook for PanelDNS

[![CI](https://github.com/hostingsimple/cert-manager-webhook-paneldns/actions/workflows/ci.yml/badge.svg)](https://github.com/hostingsimple/cert-manager-webhook-paneldns/actions/workflows/ci.yml) [![License](https://img.shields.io/github/license/hostingsimple/cert-manager-webhook-paneldns)](LICENSE) ![Kubernetes](https://img.shields.io/badge/Kubernetes-DNS--01-326CE5?logo=kubernetes&logoColor=white)

A [cert-manager](https://cert-manager.io) DNS-01 webhook solver that uses [PanelDNS](https://paneldns.com) to complete ACME challenges. Works with any Kubernetes ingress controller (nginx-ingress, Traefik, Istio, Gateway API) since cert-manager sits below all of them.

## Prerequisites

- Kubernetes 1.25+
- cert-manager v1.12+ (it issues the webhook's own serving certificate and injects its CA)
- Helm 3.8+ (OCI charts)
- A PanelDNS API token, ideally made with the **ACME DNS-01** preset (see [API token](#api-token)). Tokens look like `12|pdns_…`.

If your organisation requires approval for record changes, use a token whose user can write records without approval. A queued change (HTTP 202) cannot pass the challenge, so the solver reports it as an error.

## API token

Create the token with the **ACME DNS-01** preset (PanelDNS 3.159.0 or later):

1. In PanelDNS, go to **Settings → API tokens → New token**.
2. Under **Access**, choose **ACME DNS-01** and select the zones your certificates are for.
3. Create the token and copy it; it is shown only once. Tokens look like `12|pdns_…`.

The preset sets the scopes for you (`zones:read`, `records:read`, `records:write`) and limits the token to the zones you chose. In those zones it can only create and delete TXT records named `_acme-challenge` or `_acme-challenge.<anything>`. It cannot touch any other record, and every other zone is invisible to it, so a leaked token cannot be used to change your real DNS.

**Older PanelDNS (before 3.159.0)** has no presets. Create a full-scope token instead, with `zones:read`, `records:read` and `records:write`. It still works with this tool, but it can change any record in your account, so keep it in a secrets store.

**CNAME-delegated challenges.** If `_acme-challenge.example.com` is a CNAME to a name in another zone (for example `_acme-challenge.example.com CNAME _acme-challenge.other-zone.net`), the TXT record is written in the target zone. The token must reach that zone too: add it to the preset's zones, or use **Chosen zones and records** with a rule for the target zone and the name `_acme-challenge` (or `_acme-challenge.*`), type TXT, create and delete.

**If the token lacks access.** PanelDNS answers a zone or record outside the token's limits with `404`, as if it did not exist, so a missing zone can also mean the token was not given that zone. A write the token's rules refuse on a zone it can see answers `403` with `{"reason":"token_restricted"}`; the webhook reports it as `token_restricted` with a hint. Fix it by making a new token (restrictions are fixed when a token is created) that covers the zone, then update the token in the Secret.

## Installation

```sh
# 1. Store the API token. For a ClusterIssuer the Secret must be in cert-manager's
#    cluster resource namespace (cert-manager by default); for an Issuer, in the
#    Issuer's own namespace.
kubectl create secret generic paneldns-credentials \
  --from-literal=token='12|pdns_xxxx' \
  -n cert-manager

# 2. Install the webhook into the namespace cert-manager runs in
helm install cert-manager-webhook-paneldns \
  oci://ghcr.io/hostingsimple/charts/cert-manager-webhook-paneldns \
  --version 0.1.2 \
  --namespace cert-manager

# 3. Create a ClusterIssuer
kubectl apply -f - <<EOF
apiVersion: cert-manager.io/v1
kind: ClusterIssuer
metadata:
  name: letsencrypt-prod
spec:
  acme:
    server: https://acme-v02.api.letsencrypt.org/directory
    email: admin@example.com
    privateKeySecretRef:
      name: letsencrypt-prod-key
    solvers:
    - dns01:
        webhook:
          groupName: acme.paneldns.com
          solverName: paneldns
          config:
            apiUrl: https://app.paneldns.com
            apiTokenSecretRef:
              name: paneldns-credentials
              key: token
EOF
```

To install from a checkout instead: `helm install cert-manager-webhook-paneldns ./charts/cert-manager-webhook-paneldns -n cert-manager`.

The chart installs, following cert-manager's [webhook-example](https://github.com/cert-manager/webhook-example) chart:

- the webhook Deployment, Service and ServiceAccount;
- an `APIService` registering `v1alpha1.acme.paneldns.com`, with its CA injected by cert-manager;
- a self-signed `Issuer`, a CA `Certificate` and a serving `Certificate` for the webhook's TLS secret;
- RBAC: `extension-apiserver-authentication-reader` and `system:auth-delegator` for the webhook, a domain-solver ClusterRole letting cert-manager call it, and `get` on Secrets so the webhook can read API tokens.

## Requesting a certificate

```yaml
apiVersion: cert-manager.io/v1
kind: Certificate
metadata:
  name: wildcard-example-com
  namespace: default
spec:
  secretName: wildcard-example-com-tls
  issuerRef:
    name: letsencrypt-prod
    kind: ClusterIssuer
  dnsNames:
    - "*.example.com"
    - "example.com"
```

`example.com` and `*.example.com` both validate at `_acme-challenge.example.com`. Each challenge gets its own TXT record and each cleanup removes only its own.

cert-manager may present a challenge more than once (a retry after a lost response, a restarted webhook, another replica). PanelDNS refuses the second create as a duplicate (`422`, `"reason": "duplicate_record"` with the existing `record_id`), and the solver adopts that record, so Present succeeds and cleanup deletes it. Against a PanelDNS that sends no `reason`, it finds the record by its value instead: a challenge key is a fresh random digest, so a TXT record holding it is the solver's own. Any other `422` is still an error.

## Self-hosted PanelDNS

```yaml
# In ClusterIssuer spec.acme.solvers[0].dns01.webhook.config:
config:
  apiUrl: https://dns.yourdomain.com
  apiTokenSecretRef:
    name: paneldns-credentials
    key: token
```

## CNAME-delegated challenges

If `_acme-challenge.example.com` is a CNAME into another zone, set `cnameStrategy: Follow` on the solver. cert-manager then passes the CNAME target, and the webhook writes the TXT record in that zone, which must also be in PanelDNS, and the token must reach that zone (see [API token](#api-token)).

## Configuration reference

| Field | Default | Description |
|---|---|---|
| `apiUrl` | `https://app.paneldns.com` | PanelDNS instance URL |
| `apiTokenSecretRef.name` | — (required) | Secret holding the API token |
| `apiTokenSecretRef.key` | `token` | Key within the Secret |
| `apiTokenSecretRef.namespace` | challenge namespace | Optional. The Secret is always read from the Issuer's namespace (or cert-manager's cluster resource namespace for a ClusterIssuer); any other value is rejected, so an Issuer cannot read another namespace's Secrets |
| `ttl` | `60` | TXT record TTL in seconds; values outside PanelDNS's 60–86400 are clamped |

## Chart values

| Value | Default | Description |
|---|---|---|
| `groupName` | `acme.paneldns.com` | API group served; must match the issuer's `webhook.groupName` |
| `certManager.namespace` | `cert-manager` | Namespace cert-manager runs in |
| `certManager.serviceAccountName` | `cert-manager` | cert-manager's service account, granted permission to call the webhook |
| `image.repository` | `ghcr.io/hostingsimple/cert-manager-webhook-paneldns` | Webhook image |
| `image.tag` | chart `appVersion` | Image tag |
| `securePort` | `8443` | Port the webhook listens on in the pod (the Service listens on `service.port`, 443) |
| `replicaCount` | `1` | Replicas; cleanup works on any replica |

## Development

```sh
go vet ./...
go test ./...
helm lint --strict charts/cert-manager-webhook-paneldns
helm template paneldns charts/cert-manager-webhook-paneldns -n cert-manager
docker build -t cert-manager-webhook-paneldns:dev .
```

Solver tests run against an in-memory stub of the PanelDNS v1 API and a fake Kubernetes clientset; they never contact a real PanelDNS.

## Changes

- **0.1.2**: an error from a token limited to other records (PanelDNS `token_restricted`) now says so and points to the ACME DNS-01 preset; the README recommends that preset (PanelDNS 3.159.0+).
- **0.1.1**: Present adopts the TXT record an earlier Present of the same challenge created (a lost response, a restart, another replica), instead of failing on PanelDNS's duplicate `422`; cleanup deletes it.
- **0.1.0**: first release.

## License

MIT
