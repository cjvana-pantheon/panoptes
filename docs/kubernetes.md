# Kubernetes deployment with Helm

Use the hardened Helm chart in [charts/panoptes](../charts/panoptes/Chart.yaml) to deploy **Panoptes** onto Kubernetes 1.28 or later with a managed PostgreSQL 17 database. All workloads run as non-root UID `1000` with read-only root filesystems, `RuntimeDefault` seccomp profiles, dropped Linux capabilities (`ALL`), disabled ServiceAccount token automounting, and default-deny NetworkPolicies.

## Prerequisites

- Kubernetes `>= 1.28` with a CNI that enforces `networking.k8s.io/v1` `NetworkPolicy` resources.
- Helm `v3.14+` and `kubectl` configured for your target namespace.
- A reachable PostgreSQL 17 instance (for example CloudNativePG, AWS RDS, or Google Cloud SQL).
- Optional: [External Secrets Operator](https://external-secrets.io/) or Sealed Secrets to sync credentials without storing plaintext passwords in Git or `values.yaml`.

Verify the signed GHCR container digests before deploying:

```sh
gh attestation verify oci://ghcr.io/eventools-io/panoptes/desk:v1.1.0 --owner eventools-io
gh attestation verify oci://ghcr.io/eventools-io/panoptes/scanner:v1.1.0 --owner eventools-io
```

## 1. Provision credentials via Secret or ExternalSecret

The Panoptes Helm chart intentionally rejects inline database passwords in `values.yaml`. Create a Secret (or sync one via `ExternalSecret`) holding the owner DSN for the pre-install migration hook and the least-privilege runtime `panoptes_app` DSN:

```sh
kubectl create namespace panoptes

kubectl -n panoptes create secret generic panoptes-db \
  --from-literal=DATABASE_URL='postgresql://postgres:REPLACE_OWNER_PW@db.example.internal:5432/panoptes?sslmode=require' \
  --from-literal=PANOPTES_APP_DB_PASSWORD='REPLACE_APP_PW' \
  --from-literal=PANOPTES_APP_DATABASE_URL='postgresql://panoptes_app:REPLACE_APP_PW@db.example.internal:5432/panoptes?sslmode=require'
```

Optional mounted secret files (all mounted read-only with mode `0440` for Kubernetes Secret volumes, or `0400` owner-only; never world-readable):

- `secrets.modelKeyEncryptionExistingSecret`: 32-byte encryption key file (`PANOPTES_MODEL_KEY_ENCRYPTION_KEY_FILE`) for the AES-256-GCM model provider vault.
- `secrets.scannerGithubTokenExistingSecret`: read-only GitHub token file (`PANOPTES_SCANNER_GITHUB_TOKEN_FILE`) for private repository scanning.
- `secrets.workerProvidersExistingSecret`: optional `envFrom` Secret supplying read-only cloud/SCM provider credentials and webhook URLs to the worker.

## 2. Configure values and install

Create a minimal `values-prod.yaml` tailored to your cluster (synthetic example below):

```yaml
database:
  existingSecret: panoptes-db
  port: 5432

config:
  publicUrl: 'https://panoptes.example.com'

api:
  replicaCount: 2

scanner:
  enabled: true
  # Every engine starts off until explicitly enabled.
  engines:
    inventory: true
    code: false
    trivy: false

ingress:
  enabled: true
  className: nginx
  hosts:
    - host: panoptes.example.com
      paths:
        - path: /
          pathType: Prefix
  tls:
    - secretName: panoptes-tls
      hosts:
        - panoptes.example.com

networkPolicy:
  enabled: true
  ingressControllerNamespaceSelector:
    kubernetes.io/metadata.name: ingress-nginx
  databaseCidrs:
    - 198.51.100.10/32
  allowExternalHttpsEgress:
    worker: false
    scanner: false
```

Deploy Panoptes with Helm. The `pre-install,pre-upgrade` migration hook (`job-migrate.yaml`) applies forward-only migrations and provisions least-privilege database roles before pods start:

```sh
helm upgrade --install panoptes ./charts/panoptes \
  --namespace panoptes \
  --values values-prod.yaml \
  --wait
```

## 3. Separate browser and cluster-internal MCP listeners

When connecting autonomous agents or CI jobs via REST (`/api/v1/capabilities/*`) or Streamable HTTP MCP (`/mcp`), keep bearer traffic off the public browser Ingress:

- Enable `service.mcp.enabled: true` and `api.mcpPort.enabled: true` to create a dedicated `ClusterIP` Service (`<release>-panoptes-mcp`) and bind the separate bearer/MCP listener on port `58081` (`PANOPTES_ACCESS_CLIENT_PORT`).
- Configure **at most one** external access mode in `values.yaml` (access modes are mutually exclusive):
  - **Cloudflare Access** ([shared desk](shared-access.md)): set `config.access.enabled: true` together with `config.access.issuer`, `config.access.audience`, and `config.access.emails`.
  - **OIDC SSO** ([OIDC SSO](oidc-sso.md)): configure `config.oidc` (`enabled: true`, issuer, client ID, client secret Secret, and allowlists) -- leave `config.access.enabled: false`.
  - **Trusted Forward-Auth Proxy** ([universal access gateways](access-gateways.md)): configure `config.trustedProxy` (`enabled: true`, preset/headers, trusted peer CIDRs, optional shared secret) -- leave `config.access.enabled: false`.
  - **Gateway JWT** ([universal access gateways](access-gateways.md)): configure `config.gatewayJwt` (`enabled: true`, provider, JWKS/issuer/audience/signer settings) -- leave `config.access.enabled: false`.
- Scope allowed caller namespaces via `networkPolicy.mcpClientNamespaceSelector`.

## 4. Security hardening defaults

Every workload (`deployment-api`, `deployment-worker`, `deployment-scanner`, and `job-migrate`) enforces these controls out of the box:

| Control                        | Default value    | Purpose                                                                |
| ------------------------------ | ---------------- | ---------------------------------------------------------------------- |
| `runAsNonRoot` / `runAsUser`   | `true` / `1000`  | Matches the unprivileged `node` user in GHCR runtime and scanner imgs. |
| `readOnlyRootFilesystem`       | `true`           | Immutable container root; writable `emptyDir` mounts only for scratch. |
| `allowPrivilegeEscalation`     | `false`          | Blocks setuid binaries and ambient privilege escalation.               |
| `capabilities.drop`            | `["ALL"]`        | Removes all Linux kernel capabilities from every container.            |
| `seccompProfile.type`          | `RuntimeDefault` | Restricts container syscalls via the container runtime default filter. |
| `automountServiceAccountToken` | `false`          | Prevents mounting Kubernetes API tokens into application pods.         |
| `networkPolicy.enabled`        | `true`           | Default-deny ingress and egress; blocks RFC 1918 and `169.254.0.0/16`. |

## 5. Verify health and upgrades

Check rollout status and verify `/healthz` reports applied migrations:

```sh
kubectl -n panoptes rollout status deployment/panoptes-api
kubectl -n panoptes rollout status deployment/panoptes-worker
kubectl -n panoptes port-forward svc/panoptes 58080:80
curl -fsSL http://127.0.0.1:58080/healthz
```

Before every upgrade, take a verified logical PostgreSQL backup per [backup and recovery](recovery.md), pin the exact GHCR digest (`image.digest` and `scanner.image.digest`), and run `helm upgrade` so the `pre-upgrade` migration hook completes before rolling pods.

## Related guides

- [Operator handbook](README.md)
- [Setup and upgrades](setup.md)
- [Configuration reference](configuration.md)
- [GitHub Action and SARIF PR gate](github-action.md)
- [Backup and recovery](recovery.md)
