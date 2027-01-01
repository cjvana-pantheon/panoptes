# Kubernetes deployment with Helm

Use the hardened Helm chart in [charts/panoptes](../charts/panoptes/Chart.yaml) (or the published OCI chart at `oci://ghcr.io/eventools-io/charts/panoptes`) to deploy **Panoptes** onto Kubernetes 1.28 or later. Every Panoptes workload runs as non-root UID `1000` with read-only root filesystems, `RuntimeDefault` seccomp profiles, dropped Linux capabilities (`ALL`), disabled ServiceAccount token automounting, and default-deny NetworkPolicies.

You can deploy using either of two paths:

- **Path A (Fastest / single-cluster):** Enable the chart's built-in hardened PostgreSQL 17 StatefulSet (`postgresql.enabled=true`) with a two-key Kubernetes Secret.
- **Path B (Production / external PostgreSQL):** Connect to a managed or operator-run PostgreSQL 17 database (CloudNativePG, AWS RDS, or Google Cloud SQL).

## Prerequisites

- Kubernetes `>= 1.28` with a CNI that enforces `networking.k8s.io/v1` `NetworkPolicy` resources.
- Helm `v3.14+` and `kubectl` configured for your target namespace.
- Optional: [External Secrets Operator](https://external-secrets.io/) or Sealed Secrets to sync credentials without storing plaintext passwords in Git or `values.yaml`.

Verify the signed GHCR container digests before deploying:

```sh
gh attestation verify oci://ghcr.io/eventools-io/panoptes/desk:v2.1.0 --owner eventools-io
gh attestation verify oci://ghcr.io/eventools-io/panoptes/scanner:v2.1.0 --owner eventools-io
```

Both paths below work identically with either the OCI registry chart (`oci://ghcr.io/eventools-io/charts/panoptes --version 2.1.0`) or a local checkout (`./charts/panoptes`).

## Path A: Fastest single-cluster install (built-in PostgreSQL 17)

When `postgresql.enabled=true`, the chart deploys a hardened single-instance PostgreSQL 17 StatefulSet (`postgres:17@sha256:...`, non-root UID `999`, `readOnlyRootFilesystem: true`, `allowPrivilegeEscalation: false`, `PGDATA=/var/lib/postgresql/data/pgdata`, PVC-backed storage, SCRAM-SHA-256 authentication, and a strict NetworkPolicy allowing TCP `5432` only from Panoptes pods). You do not need to assemble DSN strings manually. The bundled database stays on PostgreSQL 17 while Compose uses 19. Changing `postgresql.image` to a new major does not move its data, and the pod will not start on the old files.

Generate two URL-safe passwords (`[a-zA-Z0-9._~-]`, 16 to 128 characters; always use `openssl rand -hex 24`, not `openssl rand -base64`) and install in two commands:

```sh
kubectl create namespace panoptes

kubectl -n panoptes create secret generic panoptes-postgresql \
  --from-literal=POSTGRES_PASSWORD="$(openssl rand -hex 24)" \
  --from-literal=PANOPTES_APP_DB_PASSWORD="$(openssl rand -hex 24)"

helm upgrade --install panoptes oci://ghcr.io/eventools-io/charts/panoptes \
  --version 2.1.0 \
  --namespace panoptes \
  --set postgresql.enabled=true \
  --set config.publicUrl=http://127.0.0.1:58080 \
  --wait
```

On initial install with `postgresql.enabled=true`, `job-migrate` runs as a regular `batch/v1` Job with `PANOPTES_MIGRATE_WAIT_SECONDS=90` so it waits cleanly while PostgreSQL initializes its PVC. On subsequent `helm upgrade` runs, `job-migrate` automatically runs as a `pre-upgrade` hook against the running StatefulSet.

To expose Panoptes behind an Ingress with TLS instead of local port-forward, set `config.publicUrl=https://panoptes.example.com`, configure `ingress.*`, and allow your Ingress controller namespace under `networkPolicy` (see [NetworkPolicy and Ingress reachability](#networkpolicy-and-ingress-reachability)). If an external reverse proxy (such as Pangolin, Cloudflare Tunnel, or an upstream load balancer) terminates TLS in front of your cluster's Traefik or NGINX Ingress, leave `ingress.tls: []` while keeping `config.publicUrl: 'https://panoptes.example.com'`.

## Path B: Production install (external or managed PostgreSQL 17)

`postgresql.enabled` defaults to `false` so production clusters connect to managed or operator-run PostgreSQL 17 (CloudNativePG, AWS RDS, Google Cloud SQL) with zero plaintext credentials in `values.yaml`.

### 1. Provision credentials via Secret or ExternalSecret

Requirements for external PostgreSQL credentials:

- **Owner `DATABASE_URL` privileges:** Migrations create least-privilege roles (`panoptes_app`, `panoptes_worker`, `panoptes_scanner`) and extensions inside a single transaction. The owner DSN MUST have `CREATEROLE` and extension privileges.
  - **CloudNativePG:** Use the `<cluster>-superuser` credentials for `DATABASE_URL`, **not** `<cluster>-app` (which lacks `CREATEROLE` and fails migration `0001` with PostgreSQL SQLSTATE `42501`).
  - **AWS RDS / Google Cloud SQL:** Use the master/admin user (`rds_superuser` or `cloudsqlsuperuser`) for `DATABASE_URL`.
- **URL-safe runtime password rule:** `PANOPTES_APP_DB_PASSWORD` (and optional `PANOPTES_SCANNER_DB_PASSWORD`) MUST match `^[a-zA-Z0-9._~-]{16,128}$`. Use `openssl rand -hex 24` (48 lowercase hex characters). Do **not** use `openssl rand -base64`, which emits `/`, `+`, and `=` characters that fail validation and break unencoded PostgreSQL URLs.
- **TLS and self-signed CA certificates:**
  - Managed Postgres with public CA roots: append `?sslmode=require` (or `?sslmode=verify-full`) to `DATABASE_URL` and `PANOPTES_APP_DATABASE_URL`.
  - In-cluster Postgres with a private/self-signed CA (such as CloudNativePG): either mount the CA ConfigMap/Secret and set `NODE_EXTRA_CA_CERTS` via `api.extraEnv` / `worker.extraEnv` / `scanner.extraEnv` (and matching volume mount) for full verification, or use `?sslmode=no-verify` / `?sslmode=disable` inside a NetworkPolicy-isolated cluster.

Create the expected Secret (`<fullname>-db`, or customize `database.existingSecret`):

```sh
kubectl create namespace panoptes

APP_PW="$(openssl rand -hex 24)"

kubectl -n panoptes create secret generic panoptes-db \
  --from-literal=DATABASE_URL='postgresql://postgres:REPLACE_OWNER_PW@db.example.internal:5432/panoptes?sslmode=require' \
  --from-literal=PANOPTES_APP_DB_PASSWORD="$APP_PW" \
  --from-literal=PANOPTES_APP_DATABASE_URL="postgresql://panoptes_app:${APP_PW}@db.example.internal:5432/panoptes?sslmode=require"
```

#### CloudNativePG (CNPG) quickstart

For Kubernetes clusters running [CloudNativePG](https://cloudnative-pg.io/documentation/current/), create a PostgreSQL 17 `Cluster` with `enableSuperuserAccess: true` (see the [CNPG Cluster documentation](https://cloudnative-pg.io/documentation/current/cluster_conf/)) so Panoptes migrations can provision `panoptes_app` and `citext`:

```yaml
apiVersion: postgresql.cnpg.io/v1
kind: Cluster
metadata:
  name: panoptes-pg
  namespace: panoptes
spec:
  instances: 1
  imageName: ghcr.io/cloudnative-pg/postgresql:17
  enableSuperuserAccess: true
  bootstrap:
    initdb:
      database: panoptes
  storage:
    size: 20Gi
```

Always point `DATABASE_URL` and `PANOPTES_APP_DATABASE_URL` at the cluster-internal read-write Service DNS (`panoptes-pg-rw.panoptes.svc.cluster.local:5432`) rather than a LoadBalancer external IP (pod-to-LoadBalancer hairpin NAT and `externalTrafficPolicy: Local` frequently drop connections on k3s/MetalLB). Build `panoptes-db` from `<cluster>-superuser`:

```sh
SUPER_PW="$(kubectl -n panoptes get secret panoptes-pg-superuser -o jsonpath='{.data.password}' | base64 -d)"
APP_PW="$(openssl rand -hex 24)"

kubectl -n panoptes create secret generic panoptes-db \
  --from-literal=DATABASE_URL="postgresql://postgres:${SUPER_PW}@panoptes-pg-rw.panoptes.svc.cluster.local:5432/panoptes?sslmode=no-verify" \
  --from-literal=PANOPTES_APP_DB_PASSWORD="$APP_PW" \
  --from-literal=PANOPTES_APP_DATABASE_URL="postgresql://panoptes_app:${APP_PW}@panoptes-pg-rw.panoptes.svc.cluster.local:5432/panoptes?sslmode=no-verify"
```

Match CNPG pods in `values.yaml` via the first-class `database.cnpg` block instead of hardcoding volatile pod CIDRs:

```yaml
database:
  existingSecret: panoptes-db
  port: 5432
  cnpg:
    existingClusterName: panoptes-pg
    namespace: panoptes
```

Setting `database.cnpg.existingClusterName` (and optional `database.cnpg.namespace`, which defaults to the release namespace) automatically emits a `NetworkPolicy` TCP `5432` egress rule with `podSelector: { cnpg.io/cluster: <name> }` and `namespaceSelector: { kubernetes.io/metadata.name: <namespace> }`. To let the chart manage the `postgresql.cnpg.io/v1` `Cluster` resource directly, set `database.cnpg.create: true` (leaves `enableSuperuserAccess: true` and wires the matching `NetworkPolicy` egress automatically). To enforce full CA verification (`?sslmode=verify-full`), mount `<cluster>-ca` (`ca.crt`) and set `NODE_EXTRA_CA_CERTS`.

Optional mounted secret files (all mounted read-only with mode `0440` for Kubernetes Secret volumes, or `0400` owner-only; never world-readable):

- `secrets.modelKeyEncryptionExistingSecret`: 32-byte encryption key file (`PANOPTES_MODEL_KEY_ENCRYPTION_KEY_FILE`) for the AES-256-GCM model provider vault.
- `secrets.scannerGithubTokenExistingSecret`: read-only GitHub token file (`PANOPTES_SCANNER_GITHUB_TOKEN_FILE`) for private repository scanning.
- `secrets.modelProviders.<provider>.existingSecret`: one LLM provider key file for the worker (and for the scanner with OpenRouter and [LiteLLM](#litellm-ai-gateway)).
- `secrets.workerProvidersExistingSecret`: optional `envFrom` Secret supplying read-only cloud/SCM provider credentials and webhook URLs to the worker.

### 2. Configure values and install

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
    redteam: false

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
    api: false
    worker: false
    scanner: false
```

For authorized [internal red-team workflows](./redteam.md), set `scanner.engines.redteam: true` explicitly. Workflow acknowledgement, exact scope, safe-probe, and model-review boundaries still apply; the default remains off.

Red-team model agents run in the worker. Scanner provider key files and gateway identity are mounted only with `scanner.engines.deepAudit=true`; enabling `scanner.engines.redteam` alone grants neither. Repository builds require working Linux Bubblewrap namespaces and a dedicated delegated cgroup-v2 runner; the default scanner pod does not provide that delegation and blocks build actions. Do not grant broader capabilities or mount the host cgroup hierarchy into this pod. The build runner cannot use target egress.

For authorized safe probes and separately acknowledged offensive HTTP actions, add only the target-specific egress required by the workflow with `networkPolicy.extraEgress`. For example, allow TCP `8080` to a private target CIDR and TCP `443` to one public address:

```yaml
networkPolicy:
  extraEgress:
    - to:
        - ipBlock:
            cidr: 10.20.0.0/16
      ports:
        - protocol: TCP
          port: 8080
    - to:
        - ipBlock:
            cidr: 203.0.113.20/32
      ports:
        - protocol: TCP
          port: 443
```

Use the exact authorized addresses and ports. The workflow scope must also explicitly authorize a private target and its port; `networkPolicy.allowExternalHttpsEgress.scanner: true` covers only public HTTPS on TCP `443`, not scoped private targets or other ports. Keep `networkPolicy.enabled: true` and the default-deny ingress and egress policies; do not disable default-deny or open broad egress.

Deploy Panoptes with Helm. In external-database mode, `job-migrate.yaml` creates an ephemeral `pre-install,pre-upgrade` hook ServiceAccount (`<fullname>-migrate` at hook weight `-10`) strictly before the `pre-install,pre-upgrade` migration Job (hook weight `-5`), inheriting `serviceAccount.annotations` (such as AWS IRSA or GKE Workload Identity) so fresh installs never hit `serviceaccount not found`:

```sh
helm upgrade --install panoptes oci://ghcr.io/eventools-io/charts/panoptes \
  --version 2.1.0 \
  --namespace panoptes \
  --values values-prod.yaml \
  --wait
```

Or from a local checkout:

```sh
helm upgrade --install panoptes ./charts/panoptes \
  --namespace panoptes \
  --values values-prod.yaml \
  --wait
```

## NetworkPolicy and Ingress reachability

The chart enables default-deny ingress and egress `NetworkPolicy` resources by default (`networkPolicy.enabled: true`):

- **DNS egress:** Allows UDP and TCP on both port `53` and port `5353` so non-root CoreDNS deployments (GKE Autopilot, Talos, hardened k3s, OpenShift, Cilium) resolve service and external hostnames cleanly.
- **Ingress controller namespace examples:** Set `networkPolicy.ingressControllerNamespaceSelector` to match your controller namespace (same-namespace pods remain allowed alongside the selector):
  - NGINX Ingress: `kubernetes.io/metadata.name: ingress-nginx`
  - Traefik (k3s default): `kubernetes.io/metadata.name: kube-system` (or `traefik`)
  - Envoy Gateway: `kubernetes.io/metadata.name: envoy-gateway-system`
  - Cloudflare Tunnel (`cloudflared`): match the namespace running `cloudflared`, or deploy `cloudflared` in the same namespace (already allowed via `podSelector: {}`)
- **Advanced Gateway API / multi-namespace peers:** Supply custom `NetworkPolicyPeer` entries in `networkPolicy.ingressFrom`.
- **LoadBalancer / NodePort Services:** When `service.type` is `LoadBalancer` or `NodePort` (and `networkPolicy.ingressFrom` is empty), or when `networkPolicy.allowExternalIngress: true`, the chart omits `from:` on `api.port` so external LoadBalancer/NodePort traffic is not dropped while keeping the cluster-internal MCP Service restricted.
- **External reverse-proxy TLS termination:** When an external reverse proxy or tunnel terminates TLS in front of Traefik or NGINX Ingress, keep `ingress.tls: []` while setting `config.publicUrl: 'https://panoptes.example.com'` so session cookies and OIDC redirect URLs use HTTPS without creating an unused cluster TLS secret.
- **Outbound HTTPS for LLMs, GitHub, cloud APIs, and webhooks:** `networkPolicy.allowExternalHttpsEgress.{api,worker,scanner}` defaults to `false` (blocking private, CGNAT, loopback, and cloud metadata CIDRs even when enabled). API HTTPS egress is automatically enabled when `config.access`, `config.oidc`, or `config.gatewayJwt` is active. Set `worker: true` and/or `scanner: true` (and `api: true` when enabling live UI OIDC or external LLM APIs from API routes) as needed.
- **Pinning OIDC egress CIDRs and IPv4-only CNIs:** Set `networkPolicy.externalHttpsEgressCidrs: ['203.0.113.20/32']` to restrict outbound TCP `443` strictly to your IdP or API peer IPs instead of broad `0.0.0.0/0` / `::/0` rules, and set `networkPolicy.enableIpv6Egress: false` on IPv4-only CNIs -- zero manual template edits required.
- **Schema validation (`values.schema.json`):** The chart ships a Draft-07 JSON Schema ([charts/panoptes/values.schema.json](../charts/panoptes/values.schema.json)) enforced automatically by `helm lint`, `helm template`, `helm install`, and `helm upgrade`. It validates TCP port ranges (`1..65535`), replica counts, `config.oidc.trustMode` values (`allowlist`, `existing_accounts`, `idp_groups`, `issuer`), `config.trustedProxy.preset` values (`pangolin`, `cloudflare`, `authelia`, `authentik`, `oauth2-proxy`, `tailscale`, `custom`, `generic`, `none`), and IPv4/IPv6 CIDR syntax in `networkPolicy.externalHttpsEgressCidrs` and `networkPolicy.databaseCidrs` while explicitly rejecting IPv4-mapped IPv6 ranges such as `::ffff:0:0/96` so CNIs never hit Go `net.ParseCIDR` errors.
- **Temporary isolation check:** When diagnosing connectivity issues on a new CNI, you can temporarily test with `--set networkPolicy.enabled=false` to confirm whether a NetworkPolicy peer selector is blocking traffic, then re-enable `networkPolicy.enabled=true` with the matching selector.

## LiteLLM AI gateway

The [model guide](models.md#litellm--openai-compatible-ai-gateway-setup) explains what a LiteLLM gateway needs. In the chart its settings are under `secrets.modelProviders.litellm`. The API, worker and scanner get all of them. Only the worker and scanner get the key or an identity token.

A gateway on the public internet, with its key in a Secret:

```yaml
secrets:
  modelProviders:
    litellm:
      baseUrl: 'https://gateway.example.com'
      allowedHosts: 'gateway.example.com'
      model: 'review-standard'
      existingSecret: panoptes-gateway-key # one key under "litellm.key"

networkPolicy:
  allowExternalHttpsEgress:
    worker: true
    scanner: true # only for deep audits
```

Leave `existingSecret` empty when an administrator pastes the key in the UI, and set `secrets.modelKeyEncryptionExistingSecret` instead. Add `allowExternalHttpsEgress.api: true` if the API should list the gateway's models with that key. Without it **Discover models** asks the worker for the list, which takes about a minute.

`allowExternalHttpsEgress` opens TCP 443 to public addresses only. A gateway in the cluster or on a private network needs its own rule and the private network setting:

```yaml
secrets:
  modelProviders:
    litellm:
      baseUrl: 'https://litellm.ai.svc.cluster.local:4000'
      allowedHosts: 'litellm.ai.svc.cluster.local'
      allowPrivateNetwork: true
      # allowInsecurePrivateHttp: true # for an http:// address

networkPolicy:
  extraEgress:
    - to:
        - namespaceSelector:
            matchLabels:
              kubernetes.io/metadata.name: ai
      ports:
        - protocol: TCP
          port: 4000
```

To use an [OIDC broker](models.md#get-keys-from-an-oidc-broker) instead of a key, leave `existingSecret` empty and set `oidc`. The broker needs a network rule as well.

```yaml
secrets:
  modelProviders:
    litellm:
      baseUrl: 'https://gateway.example.com'
      allowedHosts: 'gateway.example.com'
      oidc:
        brokerUrl: 'https://broker.example.com/token'
        allowedHosts: 'broker.example.com'
        source: k8s_sa_token_file
        audience: panoptes-gateway

scanner:
  serviceAccountName: panoptes-scanner # an existing service account
```

- `k8s_sa_token_file` mounts a token of the pod's service account that is valid for `audience` only. `serviceAccount.automountServiceAccountToken` stays `false`. The broker has to trust the cluster's issuer.
- `gcp_metadata` uses the pod's Google identity through Workload Identity on GKE. Annotate the service account in `serviceAccount.annotations`. The chart then adds a network policy that lets the worker and scanner reach the metadata server.
- The worker and scanner share the release's service account unless you set `worker.serviceAccountName` or `scanner.serviceAccountName`. With a broker and deep audit on, the chart refuses to render while both use the same account, because a broker can revoke the previous key of an identity on each exchange. It does not create the extra account. For the same reason, keep `worker.replicaCount` and `scanner.replicaCount` at 1 with a broker.

After the install, an administrator attests data retention and chooses the model in **Settings -> Models & budget**.

## Production add-ons (Gateway API, HPA, ServiceMonitor, GitOps)

All enterprise add-ons start off by default so the chart deploys cleanly on minimal clusters without requiring extra CRDs.

### Kubernetes Gateway API (`HTTPRoute`)

When using Envoy Gateway, Cilium Gateway, Traefik v3 Gateway API, or Istio instead of `Ingress`, enable `httpRoute` (`gateway.networking.k8s.io/v1`):

```yaml
ingress:
  enabled: false

httpRoute:
  enabled: true
  parentRefs:
    - name: eg-gateway
      namespace: envoy-gateway-system
      sectionName: https
  hostnames:
    - panoptes.example.com
  # Optional custom Gateway API rules; defaults to PathPrefix "/" -> panoptes Service.
  rules: []

networkPolicy:
  ingressControllerNamespaceSelector:
    kubernetes.io/metadata.name: envoy-gateway-system
```

### Horizontal Pod Autoscaling (`HPA`)

Enable `api.autoscaling` to render an `autoscaling/v2` `HorizontalPodAutoscaler` targeting `Deployment/<fullname>-api`. When enabled, the chart omits `spec.replicas` from `deployment-api.yaml` so `helm upgrade`, ArgoCD, and Flux do not fight HPA scaling decisions:

```yaml
api:
  autoscaling:
    enabled: true
    minReplicas: 2
    maxReplicas: 10
    targetCPUUtilizationPercentage: 75
    targetMemoryUtilizationPercentage: 80
```

### Prometheus Operator (`ServiceMonitor`)

Enable `metrics.serviceMonitor` to render a `monitoring.coreos.com/v1` `ServiceMonitor` targeting the API Service. Set `prometheusNamespaceSelector` so default-deny `NetworkPolicy` allows Prometheus pods in that namespace to reach `api.port`:

```yaml
metrics:
  serviceMonitor:
    enabled: true
    path: /metrics
    interval: 30s
    additionalLabels:
      release: kube-prometheus-stack
    prometheusNamespaceSelector:
      kubernetes.io/metadata.name: monitoring
```

### Opt-in Linux eBPF CO-RE Kernel EDR DaemonSet (`edr.enabled`)

The chart includes an optional, strictly defensive, read-only Linux eBPF CO-RE Kernel EDR `DaemonSet` (`templates/edr-daemonset.yaml`, disabled by default with `edr.enabled: false`). In native `edr.mode: ebpf` mode, pods run `privileged: false` with `readOnlyRootFilesystem: true`, `allowPrivilegeEscalation: false`, `capabilities.drop: ["ALL"]`, and only `CAP_BPF` + `CAP_PERFMON` (no `CAP_SYS_ADMIN`) alongside read-only `/sys/kernel/btf` and `/sys/kernel/tracing` mounts. In adapter modes (`tetragon`, `falco`, `auditd`, `proc`), pods run as non-root UID `1000` with zero added Linux capabilities.

Pods run `ghcr.io/eventools-io/panoptes/edr-sensor`, published for `linux/amd64` and `linux/arm64` with each release after v1.4.0. The tag defaults to the chart's version. Set `edr.image.digest` to pin one build.

On shared access gateway deployments (Cloudflare Access, Trusted Forward-Auth Proxy / Pangolin, Gateway JWT) and dual-listener OIDC deployments (`api.mcpPort.enabled: true`), the public browser origin (`config.publicUrl`) intentionally blocks telemetry intake (`/v1/edr/heartbeat`, `/v1/edr/ingest`, `/v1/siem/ingest`) with HTTP `403`. Always route the EDR DaemonSet to a reachable, protected path into the private client intake listener (`PANOPTES_ACCESS_CLIENT_PORT`, ClusterIP Service `<fullname>-mcp:58081`) -- either through an internal TLS ingress/proxy targeting `<fullname>-mcp:58081` or directly to `<fullname>-mcp:58081` inside an encrypted mTLS service mesh:

```yaml
# Option 1 (recommended): internal TLS ingress/proxy terminating TLS in front of
# the private client intake Service (<fullname>-mcp:58081 / PANOPTES_ACCESS_CLIENT_PORT).
# Enable api.mcpPort alongside your active access gateway or OIDC mode.
api:
  mcpPort:
    enabled: true

service:
  mcp:
    enabled: true

edr:
  enabled: true
  mode: ebpf # or tetragon, falco, auditd, proc, auto
  endpoint: 'https://panoptes-intake.internal'
  allowedHosts: 'panoptes-intake.internal'
  allowPrivateEndpoint: true
  allowInsecureHttp: false
  tokenExistingSecret: panoptes-edr-token
  tokenKey: token
```

For clusters running an encrypted mTLS service mesh (such as Istio, Linkerd, or Cilium transparent encryption) or a trusted isolated internal transport, you can omit `edr.endpoint` (so the chart targets `http://<fullname>-mcp:58081` when `service.mcp.enabled` or `api.mcpPort.enabled` is enabled, or `http://<fullname>:<service.port>` on standalone desks, and automatically sets `PANOPTES_EDR_ALLOW_PRIVATE_ENDPOINT=true` with `PANOPTES_EDR_ALLOWED_HOSTS` pinned to the Service host) and explicitly opt into `edr.allowInsecureHttp: true` (ensuring your mesh/sidecar rewrites upstream `Host` to `127.0.0.1:58081` on separated client listeners, or adding `<fullname>:<service.port>` to `config.allowedHosts` on standalone desks):

```yaml
edr:
  enabled: true
  mode: ebpf
  endpoint: '' # defaults to http://<fullname>-mcp:58081 when mcpPort/service.mcp is enabled
  allowInsecureHttp: true # permitted ONLY inside an encrypted mTLS service mesh or trusted internal transport
  tokenExistingSecret: panoptes-edr-token
  tokenKey: token
```

Required host, TLS, and peer settings for EDR intake:

- **`allowedHosts` and `Host` header requirements:**
  - Pin `edr.allowedHosts` (`PANOPTES_EDR_ALLOWED_HOSTS`) to the exact internal intake hostname when overriding `edr.endpoint`, and set `edr.allowPrivateEndpoint: true` whenever that hostname resolves to a private or cluster IP.
  - On separated private client listeners (`PANOPTES_ACCESS_CLIENT_PORT`, `<fullname>-mcp:58081`), the API requires a loopback `Host` header matching the client port (`127.0.0.1:58081`, `localhost:58081`, or `[::1]:58081`), an `Authorization: Bearer <token>` header, and zero `Cookie`, gateway identity assertion, or proxy-forwarded (`X-Forwarded-For`, `Forwarded`, `X-Real-IP`, `X-Forwarded-Host`) headers. Configure any internal TLS ingress/proxy or mTLS sidecar fronting `<fullname>-mcp:58081` to rewrite upstream `Host` to `127.0.0.1:58081` and strip forwarded headers.
  - On standalone deployments without an external access gateway or separated `api.mcpPort`, add the internal intake hostname or Service `host:port` (for example `panoptes-intake.internal` or `panoptes:80`) to `config.allowedHosts` (`PANOPTES_ALLOWED_HOSTS`) so the API accepts that `Host` header.
- **TLS and peer requirements:** `edr.endpoint` requires `https://` by default so the collector bearer token stays encrypted in transit (`helm template` fails closed on `http://` unless `edr.allowInsecureHttp: true`). Set `edr.allowInsecureHttp: true` **only** inside an encrypted mTLS service mesh or trusted isolated internal transport (plaintext `http://` to public IPs is unconditionally rejected by the sensor). When using a private CA for an internal TLS endpoint, mount the CA certificate and set `NODE_EXTRA_CA_CERTS` via `edr.extraEnv`. The private client listener also restricts TCP peers to container-local / cluster-private ranges (`127.0.0.0/8`, `::1`, RFC 1918, `fc00::/7`, `fe80::/10`; public IPs and CGNAT `100.64.0.0/10` are rejected).
- **NetworkPolicy alignment:** Enabling `edr.enabled: true` automatically allows EDR pods to reach the API's client intake port (`api.mcpPort.port` when enabled, otherwise `api.port`). When routing through an internal TLS ingress or proxy outside the API pods, add matching egress rules under `networkPolicy.extraEgress` and allow that proxy namespace via `networkPolicy.mcpClientNamespaceSelector`.

See [Behavioral ML, WAF mitigations, eBPF EDR, and SIEM](behavioral-edr-siem.md#opt-in-linux-ebpf-co-re-kernel-edr), [Separate browser and cluster-internal MCP listeners](#separate-browser-and-cluster-internal-mcp-listeners), and [sensor/ebpf/README.md](../sensor/ebpf/README.md) for collector token provisioning and NetworkPolicy routing.

### GitOps production examples (k3s/CNPG/Authentik, ArgoCD, Flux)

Ready-to-adapt, redacted production manifests live under `examples/kubernetes/`:

- [k3s + CloudNativePG + Authentik OIDC + Traefik values](../examples/kubernetes/cnpg-authentik-traefik-values.yaml): uses `database.cnpg.existingClusterName` + `database.cnpg.namespace` (no manual pod CIDRs), `ingress.tls: []` behind an upstream TLS proxy, pinned `networkPolicy.externalHttpsEgressCidrs`, HPA, and a separate cluster-internal MCP listener.
- [ArgoCD `Application`](../examples/kubernetes/argocd-application.yaml): pulls `oci://ghcr.io/eventools-io/charts/panoptes` with `PreSync` migration and `PostSync` `/healthz` verification hooks plus `ignoreDifferences` for HPA-managed replicas.
- [Flux `OCIRepository` + `HelmRelease`](../examples/kubernetes/flux-helmrelease.yaml): pulls the OCI chart tarball (`application/vnd.cncf.helm.chart.content.v1.tar+gzip`) with automated rollback remediation and `test.enable: true` running `helm test` after every release.

## Separate browser and cluster-internal MCP listeners

When connecting autonomous agents or CI jobs via REST (`/api/v1/capabilities/*`) or Streamable HTTP MCP (`/mcp`), keep bearer traffic off the public browser Ingress:

- Enable `service.mcp.enabled: true` and `api.mcpPort.enabled: true` to create a dedicated `ClusterIP` Service (`<fullname>-mcp`) and bind the separate bearer/MCP listener on port `58081` (`PANOPTES_ACCESS_CLIENT_PORT`).
- `api.mcpPort.enabled: true` requires an active access mode (validated fail-fast during `helm template` and `helm install`). Without an access mode, REST and MCP clients already use the main API listener.
- Configure **at most one** external access mode in `values.yaml` (enforced fail-fast by the chart):
  - **Cloudflare Access** ([shared desk](shared-access.md)): set `config.access.enabled: true` together with `config.access.issuer`, `config.access.audience`, and `config.access.emails`.
  - **OIDC SSO** ([OIDC SSO](oidc-sso.md), including [Authentik OIDC setup](oidc-sso.md#authentik-oidc-setup)): configure `config.oidc` (`enabled: true`, `issuer`, `clientId`, `clientSecretExistingSecret`, and `trustMode`: `allowlist` with `allowedDomains`/`allowedEmails`, `existing_accounts` for pre-created Panoptes accounts, `idp_groups` with `allowedGroups`/`adminGroups`, or `issuer` for IdP application-policy enforcement) for read-only Helm-managed SSO, or leave `config.oidc.enabled: false` and configure OIDC SSO live in the web console under **Settings -> Integrations** (`/providers`) with zero pod restarts (enable `networkPolicy.allowExternalHttpsEgress.api: true` and optionally pin `networkPolicy.externalHttpsEgressCidrs: ['<idp-ip>/32']` so API pods can reach your IdP over HTTPS) -- leave `config.access.enabled: false`.
  - **Trusted Forward-Auth Proxy** ([universal access gateways](access-gateways.md)): configure `config.trustedProxy` (`enabled: true`, preset such as `pangolin`/`authelia`/`authentik`/`oauth2-proxy`/`tailscale`/`custom`, trusted peer CIDRs, optional shared secret) -- leave `config.access.enabled: false`.
  - **Gateway JWT** ([universal access gateways](access-gateways.md)): configure `config.gatewayJwt` (`enabled: true`, provider, JWKS/issuer/audience/signer settings) -- leave `config.access.enabled: false`.
- Scope allowed caller namespaces via `networkPolicy.mcpClientNamespaceSelector`.

### Pangolin trusted-proxy `values.yaml` example

When running Panoptes behind Pangolin / Newt in Kubernetes, use the first-class `pangolin` preset (`PANOPTES_TRUSTED_PROXY_PRESET=pangolin`), which reads Pangolin's native `Remote-Email`, `Remote-Name`, `Remote-User` (optional for email-only OTP), and `Remote-Role` headers while keeping MCP/CLI bearer traffic on the cluster-internal Service:

```yaml
config:
  publicUrl: 'https://panoptes.example.com'
  trustedProxy:
    enabled: true
    preset: pangolin
    ips: '10.42.0.0/16'
    domains: 'example.com'
    requiredGroup: 'admin'
    secretExistingSecret: 'panoptes-trusted-proxy'
    secretKey: trusted-proxy-secret

api:
  mcpPort:
    enabled: true

service:
  mcp:
    enabled: true
```

Scope `config.trustedProxy.ips` strictly to your Newt/Traefik pod CIDR (never `0.0.0.0/0`), strip client-supplied `Remote-Email`, `Remote-Name`, `Remote-User`, `Remote-Role`, and `X-Panoptes-Proxy-Secret` headers at the proxy, and store the matching shared secret in the `panoptes-trusted-proxy` Kubernetes Secret under `trusted-proxy-secret`.

### Opt-in public proxied MCP route (`config.publicMcp.enabled` and `ingress.mcp`)

By default, gateway deployments (Pangolin, Cloudflare Access, Trusted Forward-Auth Proxy, Gateway JWT) and dual-listener OIDC deployments (`api.mcpPort.enabled: true`) reject `POST /mcp` on the public browser listener with HTTP `403`. When external MCP clients need to reach `https://<host>/mcp` through Pangolin, Traefik, NGINX, Cloudflare Access, or Gateway API without deploying a separate unguarded secondary API pod, enable the strictly opt-in public MCP carve-out directly on your existing `panoptes-api` pods:

```yaml
config:
  publicUrl: 'https://panoptes.example.com'
  publicMcp:
    enabled: true
  trustedProxy:
    enabled: true
    preset: pangolin
    ips: '10.42.0.0/16'
    domains: 'example.com'
    requiredGroup: 'admin'
    secretExistingSecret: 'panoptes-trusted-proxy'
    secretKey: trusted-proxy-secret

ingress:
  enabled: true
  className: traefik
  hosts:
    - host: panoptes.example.com
      paths:
        - path: /
          pathType: Prefix
  # Dedicated Ingress (<fullname>-mcp) routing ONLY exact path /mcp directly to the existing
  # panoptes API Service with higher priority and without browser forward-auth annotations.
  mcp:
    enabled: true
    annotations:
      traefik.ingress.kubernetes.io/router.priority: '1000'
```

- **Zero extra Deployments:** `<fullname>-mcp` routes strictly `path: /mcp` (`pathType: Exact`) directly to the existing release `Service/<fullname>` (`service.port`), inheriting the release's exact `NetworkPolicy`, `ServiceAccount`, security context, and image.
- **Fail-closed API guardrails:** When `PANOPTES_PUBLIC_MCP_ENABLED=true`, ONLY `POST /mcp` is carved out on the public listener, and ONLY when `Host` matches `PANOPTES_PUBLIC_URL` (or `PANOPTES_ALLOWED_HOSTS`), `Cookie` is absent, `Authorization: Bearer <token>` is present, and `Origin` (when sent) matches the allowed origin. Gateway identity headers are never trusted on `/mcp`, and every other route (`/`, `/api/v1/*`, `/signin`, `/v1/logs`, `/healthz`) keeps 100% of its browser gateway or OIDC protections.
- **Pangolin / proxy bypass rule:** Add an exact-path bypass rule for `/mcp` in Pangolin (or your upstream proxy) so Bearer MCP requests reach the cluster without browser OTP/OIDC redirects while keeping browser authentication enforced on `/*`.
- **Gateway API (`HTTPRoute`):** When `httpRoute.enabled: true` and `config.publicMcp.enabled: true` (with default `httpRoute.rules: []`), the chart automatically emits an `Exact` `/mcp` rule ahead of the `PathPrefix` `/` rule pointing to the existing API Service.

## Security hardening defaults

Every Panoptes workload (`deployment-api`, `deployment-worker`, `deployment-scanner`, and `job-migrate`) enforces these controls out of the box (and optional `postgresql` runs as UID `999` with the same read-only, non-root, drop-`ALL`, `RuntimeDefault` posture):

| Control                        | Default value    | Purpose                                                                |
| ------------------------------ | ---------------- | ---------------------------------------------------------------------- |
| `runAsNonRoot` / `runAsUser`   | `true` / `1000`  | Matches the unprivileged `node` user in GHCR runtime and scanner imgs. |
| `readOnlyRootFilesystem`       | `true`           | Immutable container root; writable `emptyDir` mounts only for scratch. |
| `allowPrivilegeEscalation`     | `false`          | Blocks setuid binaries and ambient privilege escalation.               |
| `capabilities.drop`            | `["ALL"]`        | Removes all Linux kernel capabilities from every container.            |
| `seccompProfile.type`          | `RuntimeDefault` | Restricts container syscalls via the container runtime default filter. |
| `automountServiceAccountToken` | `false`          | Prevents mounting Kubernetes API tokens into application pods.         |
| `networkPolicy.enabled`        | `true`           | Default-deny ingress and egress; blocks RFC 1918 and `169.254.0.0/16`. |

## Verify health and upgrades

Run the bundled hardened Helm smoke test (`templates/tests/test-connection.yaml`, non-root UID `1000`, `readOnlyRootFilesystem: true`, `capabilities.drop: ["ALL"]`, scoped `-test-egress` NetworkPolicy) to verify `http://<api-service>:<port>/healthz` returns HTTP `200` inside the cluster:

```sh
helm test panoptes -n panoptes
```

You can also inspect rollout status and verify `/healthz` manually over `kubectl port-forward` (because `/healthz` intentionally requires a loopback `Host` header and zero proxy-forwarded headers, requesting `/healthz` through a public Ingress returns `403`):

```sh
kubectl -n panoptes rollout status deployment/panoptes-api
kubectl -n panoptes rollout status deployment/panoptes-worker
kubectl -n panoptes port-forward svc/panoptes 58080:80
curl -fsSL -H "Host: 127.0.0.1:58080" http://127.0.0.1:58080/healthz
```

Create your first administrator account directly inside the running API pod using the bundled `/opt/desk/api/bin/admin-create.js` CLI (reads the password from stdin or a restricted `--password-file`, never command-line arguments; set `config.localAuthEnabled: false` to disable local password and passkey sign-in when relying exclusively on OIDC). Once signed in on `/signin`, operators can manage their local password and register WebAuthn passkeys from **Account menu -> Account security**:

```sh
printf '%s\n' 'REPLACE_WITH_STRONG_PASSWORD' | kubectl -n panoptes exec -i deploy/panoptes-api -- \
  node /opt/desk/api/bin/admin-create.js --email admin@example.com --name "Platform Admin" --password-stdin
```

Before every upgrade, take a verified logical PostgreSQL backup per [backup and recovery](recovery.md), pin the exact GHCR digest (`image.digest` and `scanner.image.digest`), and run `helm upgrade` so the `pre-upgrade` migration hook completes before rolling pods.

Charts before 2.0.0 put their version into the volume claim template of the built-in PostgreSQL (`postgresql.enabled=true`). Kubernetes refuses any change there, so `helm upgrade` to a new chart version failed after the migrations had run. From 2.0.0 on, the chart reads the live StatefulSet and keeps its labels, so `helm upgrade` works from any earlier chart. Tools that apply the output of `helm template`, such as Argo CD, cannot read the live object. With those, delete the old StatefulSet once, for the first sync to chart 2.0.0 or later. This keeps the database pod and the volume. Kubernetes does not let anyone change the finished migration Job either, so delete it before every sync to another chart version:

1. Pause automated sync. With `selfHeal: true`, Argo CD can otherwise put the old StatefulSet back.
2. Set the new chart version, `targetRevision` in Argo CD.
3. Run the commands below, then sync. Later versions need only the second one.
4. Turn automated sync on again.

```sh
kubectl -n panoptes delete statefulset panoptes-postgresql --cascade=orphan
kubectl -n panoptes delete job panoptes-migrate-1 --ignore-not-found
```

## Troubleshooting

If **Analyze behavioral activity** is missing from **Jobs**, check the worker and recent event intake. The scheduler coordinates replicas through PostgreSQL and waits one hour after a failed run. A worker that loses its lease rolls back the analysis.

Both `job-migrate` and `deployment-api` emit secret-safe diagnostic codes and reasons on startup failure without logging URLs, passwords, or SQL. Inspect logs with `kubectl -n panoptes logs job/<job-name>` or `kubectl -n panoptes logs deploy/panoptes-api`.

| Symptom                                                 | Likely cause                                                                                                    | Resolution                                                                                                                                                                |
| ------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `serviceaccount "panoptes" not found` on `helm install` | Installing chart `<= 1.1.0` where `job-migrate` referenced the non-hook release ServiceAccount.                 | Upgrade to chart `>= 1.1.2`, which emits an ephemeral `<fullname>-migrate` hook ServiceAccount (weight `-10`) before `job-migrate` (weight `-5`).                         |
| `CrashLoopBackOff` or `/healthz` HTTP `403`             | Running image `v1.1.0` (which rejected container-bridge kubelet peers on `/healthz`) or curling via Ingress.    | Use image `>= v1.1.2` (chart default), verify probe `Host: 127.0.0.1:58080`, and test `/healthz` via `kubectl port-forward` with `-H "Host: 127.0.0.1:58080"`.            |
| `job-migrate` fails with password, `42501`, or TLS code | Base64 password chars, non-superuser CloudNativePG `-app` DSN, or self-signed Postgres CA.                      | Generate passwords with `openssl rand -hex 24`, use `<cluster>-superuser` for `DATABASE_URL`, and configure `NODE_EXTRA_CA_CERTS` or `sslmode` per Path B.                |
| `updates to statefulset spec ... are forbidden`         | Built-in PostgreSQL installed by a chart `< 2.0.0`, upgraded to another chart below 2.0.0 or by Argo CD.        | Upgrade to chart `>= 2.0.0`. With Argo CD, first follow the one-time step in [Verify health and upgrades](#verify-health-and-upgrades).                                   |
| API restarts, `config.publicUrl` is `http://127.0.0.1`  | Chart `< 2.0.0`. The API wants a private folder for ChatGPT sign-in, and the volume it got was open to others.  | Upgrade to chart `>= 2.0.0`.                                                                                                                                              |
| Database timeout/refused via LoadBalancer URI           | Hairpin NAT (`externalTrafficPolicy: Local`) on k3s/MetalLB or NetworkPolicy pod/CIDR mismatch on LB IP.        | Point `DATABASE_URL` and `PANOPTES_APP_DATABASE_URL` at cluster-internal Service DNS (`<svc>.<ns>.svc.cluster.local:5432`) and match pods with `databasePodSelector`.     |
| `504 Gateway Timeout` through Ingress or LoadBalancer   | Default-deny `NetworkPolicy` blocks the Ingress controller namespace or external LB traffic.                    | Set `networkPolicy.ingressControllerNamespaceSelector`, `networkPolicy.ingressFrom`, or `service.type=LoadBalancer`; verify with temporary `networkPolicy.enabled=false`. |
| `ENOTFOUND` or `EAI_AGAIN` DNS lookup failures          | Non-root CoreDNS listening on port `5353` (GKE Autopilot, Talos, hardened k3s, OpenShift, Cilium).              | Upgrade to chart `>= 1.1.2`, which allows UDP and TCP `5353` alongside `53` in `-dns-and-db`.                                                                             |
| Browser sign-in loop over `kubectl port-forward`        | `config.publicUrl` starts with `https://`, so session cookies set `Secure` and browsers drop them on `http://`. | Access Panoptes through HTTPS Ingress matching `config.publicUrl`, or set `config.publicUrl=http://127.0.0.1:58080` while evaluating over local `port-forward`.           |

## Related guides

- [Operator handbook](README.md)
- [Setup and upgrades](setup.md)
- [Configuration reference](configuration.md)
- [GitHub Action and SARIF PR gate](github-action.md)
- [Behavioral ML, WAF mitigations, eBPF EDR, and SIEM](behavioral-edr-siem.md)
- [Backup and recovery](recovery.md)
