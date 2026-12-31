{{/*
Expand the name of the chart.
*/}}
{{- define "panoptes.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" }}
{{- end }}

{{/*
Create a default fully qualified app name.
*/}}
{{- define "panoptes.fullname" -}}
{{- if .Values.fullnameOverride }}
{{- .Values.fullnameOverride | trunc 63 | trimSuffix "-" }}
{{- else }}
{{- $name := default .Chart.Name .Values.nameOverride }}
{{- if contains $name .Release.Name }}
{{- .Release.Name | trunc 63 | trimSuffix "-" }}
{{- else }}
{{- printf "%s-%s" .Release.Name $name | trunc 63 | trimSuffix "-" }}
{{- end }}
{{- end }}
{{- end }}

{{/*
Create chart name and version as used by the chart label.
*/}}
{{- define "panoptes.chart" -}}
{{- printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" }}
{{- end }}

{{/*
Common labels applied to every resource.
*/}}
{{- define "panoptes.labels" -}}
helm.sh/chart: {{ include "panoptes.chart" . }}
{{ include "panoptes.selectorLabels" . }}
{{- if .Chart.AppVersion }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
{{- end }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- with .Values.commonLabels }}
{{ toYaml . }}
{{- end }}
{{- end }}

{{/*
Base selector labels.
*/}}
{{- define "panoptes.selectorLabels" -}}
app.kubernetes.io/name: {{ include "panoptes.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end }}

{{/*
Component-specific selector labels.
*/}}
{{- define "panoptes.componentSelectorLabels" -}}
app.kubernetes.io/name: {{ include "panoptes.name" .root }}
app.kubernetes.io/instance: {{ .root.Release.Name }}
app.kubernetes.io/component: {{ .component }}
{{- end }}

{{/*
Component-specific full labels.
*/}}
{{- define "panoptes.componentLabels" -}}
helm.sh/chart: {{ include "panoptes.chart" .root }}
{{ include "panoptes.componentSelectorLabels" . }}
{{- if .root.Chart.AppVersion }}
app.kubernetes.io/version: {{ .root.Chart.AppVersion | quote }}
{{- end }}
app.kubernetes.io/managed-by: {{ .root.Release.Service }}
{{- with .root.Values.commonLabels }}
{{ toYaml . }}
{{- end }}
{{- end }}

{{/*
Labels of the built-in PostgreSQL volume claim template. Kubernetes refuses any change to this part of
a StatefulSet, so the labels hold no version, and an upgrade keeps the ones the live object has. Charts
before 2.0.0 put their version there. "helm template" and Argo CD cannot read the live object.
*/}}
{{- define "panoptes.postgresqlClaimLabels" -}}
{{- $labels := include "panoptes.componentSelectorLabels" (dict "root" . "component" "postgresql") | fromYaml }}
{{- $live := lookup "apps/v1" "StatefulSet" .Release.Namespace (printf "%s-postgresql" (include "panoptes.fullname" .)) | default dict }}
{{- range dig "spec" "volumeClaimTemplates" list $live }}
{{- if eq .metadata.name "data" }}
{{- $labels = .metadata.labels | default dict }}
{{- end }}
{{- end }}
{{- toYaml $labels }}
{{- end }}

{{/*
ServiceAccount name.
*/}}
{{- define "panoptes.serviceAccountName" -}}
{{- if .Values.serviceAccount.create }}
{{- default (include "panoptes.fullname" .) .Values.serviceAccount.name }}
{{- else }}
{{- default "default" .Values.serviceAccount.name }}
{{- end }}
{{- end }}

{{/*
ServiceAccount name for the database migration job.
Uses a dedicated ephemeral pre-install/pre-upgrade hook ServiceAccount when managing
the ServiceAccount with an external database, because templates/serviceaccount.yaml is
not created until after pre-install hooks complete.
*/}}
{{- define "panoptes.migrateServiceAccountName" -}}
{{- if and .Values.serviceAccount.create (not .Values.postgresql.enabled) -}}
{{- printf "%s-migrate" (include "panoptes.fullname" .) }}
{{- else -}}
{{- include "panoptes.serviceAccountName" . }}
{{- end }}
{{- end }}

{{/*
Desk container image reference (supports optional immutable digest).
*/}}
{{- define "panoptes.deskImage" -}}
{{- if .Values.image.digest }}
{{- printf "%s@%s" .Values.image.repository .Values.image.digest }}
{{- else }}
{{- $tag := default (printf "v%s" .Chart.AppVersion) .Values.image.tag }}
{{- printf "%s:%s" .Values.image.repository $tag }}
{{- end }}
{{- end }}

{{/*
Scanner container image reference (supports optional immutable digest).
*/}}
{{- define "panoptes.scannerImage" -}}
{{- if .Values.scanner.image.digest }}
{{- printf "%s@%s" .Values.scanner.image.repository .Values.scanner.image.digest }}
{{- else }}
{{- $tag := default (printf "v%s" .Chart.AppVersion) .Values.scanner.image.tag }}
{{- printf "%s:%s" .Values.scanner.image.repository $tag }}
{{- end }}
{{- end }}

{{/*
EDR sensor container image reference (supports optional immutable digest).
*/}}
{{- define "panoptes.edrImage" -}}
{{- if .Values.edr.image.digest }}
{{- printf "%s@%s" .Values.edr.image.repository .Values.edr.image.digest }}
{{- else }}
{{- $tag := default (printf "v%s" .Chart.AppVersion) .Values.edr.image.tag }}
{{- printf "%s:%s" .Values.edr.image.repository $tag }}
{{- end }}
{{- end }}

{{/*
Database secret name (defaults to <fullname>-db; plaintext passwords are never stored in values.yaml).
*/}}
{{- define "panoptes.databaseSecretName" -}}
{{- default (printf "%s-db" (include "panoptes.fullname" .)) .Values.database.existingSecret }}
{{- end }}

{{/*
Built-in PostgreSQL secret name (defaults to <fullname>-postgresql; holds POSTGRES_PASSWORD and PANOPTES_APP_DB_PASSWORD).
*/}}
{{- define "panoptes.postgresqlSecretName" -}}
{{- default (printf "%s-postgresql" (include "panoptes.fullname" .)) .Values.postgresql.existingSecret }}
{{- end }}

{{/*
Built-in PostgreSQL container image reference (pinned to multi-arch digest by default).
*/}}
{{- define "panoptes.postgresqlImage" -}}
{{- if .Values.postgresql.image.digest }}
{{- if .Values.postgresql.image.tag }}
{{- printf "%s:%s@%s" .Values.postgresql.image.repository .Values.postgresql.image.tag .Values.postgresql.image.digest }}
{{- else }}
{{- printf "%s@%s" .Values.postgresql.image.repository .Values.postgresql.image.digest }}
{{- end }}
{{- else }}
{{- printf "%s:%s" .Values.postgresql.image.repository .Values.postgresql.image.tag }}
{{- end }}
{{- end }}

{{/*
Effective CloudNativePG (CNPG) cluster name when database.cnpg.create or database.cnpg.existingClusterName is set.
*/}}
{{- define "panoptes.cnpgClusterName" -}}
{{- if .Values.database.cnpg.create -}}
{{- default (printf "%s-pg" (include "panoptes.fullname" .)) .Values.database.cnpg.name -}}
{{- else if .Values.database.cnpg.existingClusterName -}}
{{- .Values.database.cnpg.existingClusterName -}}
{{- end -}}
{{- end }}

{{/*
Effective CloudNativePG (CNPG) namespace (defaults to the release namespace).
*/}}
{{- define "panoptes.cnpgNamespace" -}}
{{- if .Values.database.cnpg.create -}}
{{- .Release.Namespace -}}
{{- else if .Values.database.cnpg.existingClusterName -}}
{{- default .Release.Namespace .Values.database.cnpg.namespace -}}
{{- end -}}
{{- end }}

{{/*
Fail-fast values validation run during helm lint, template, install, and upgrade.
*/}}
{{- define "panoptes.validateValues" -}}
{{- $modes := list -}}
{{- if .Values.config.access.enabled }}{{- $modes = append $modes "config.access" -}}{{- end -}}
{{- if .Values.config.oidc.enabled }}{{- $modes = append $modes "config.oidc" -}}{{- end -}}
{{- if .Values.config.trustedProxy.enabled }}{{- $modes = append $modes "config.trustedProxy" -}}{{- end -}}
{{- if .Values.config.gatewayJwt.enabled }}{{- $modes = append $modes "config.gatewayJwt" -}}{{- end -}}
{{- if gt (len $modes) 1 -}}
{{- fail (printf "Enable at most one access mode in values.yaml (found %s). Choose only one of config.access, config.oidc, config.trustedProxy, or config.gatewayJwt." (join ", " $modes)) -}}
{{- end -}}
{{- if .Values.config.oidc.enabled -}}
{{- $trustMode := default "allowlist" .Values.config.oidc.trustMode -}}
{{- $oidcDomains := trim (default "" .Values.config.oidc.allowedDomains) -}}
{{- $oidcEmails := trim (default "" .Values.config.oidc.allowedEmails) -}}
{{- $oidcAllowedGroups := trim (default "" .Values.config.oidc.allowedGroups) -}}
{{- $oidcAdminGroups := trim (default "" .Values.config.oidc.adminGroups) -}}
{{- if and (eq $trustMode "allowlist") (not $oidcDomains) (not $oidcEmails) -}}
{{- fail "config.oidc.enabled=true with trustMode=allowlist requires config.oidc.allowedDomains or config.oidc.allowedEmails (or set config.oidc.trustMode to existing_accounts, idp_groups, or issuer)." -}}
{{- end -}}
{{- if and (eq $trustMode "idp_groups") (not $oidcAllowedGroups) (not $oidcAdminGroups) -}}
{{- fail "config.oidc.enabled=true with trustMode=idp_groups requires config.oidc.allowedGroups or config.oidc.adminGroups." -}}
{{- end -}}
{{- end -}}
{{- if and .Values.api.mcpPort.enabled (eq (len $modes) 0) -}}
{{- fail "api.mcpPort.enabled requires an active access mode (config.access, config.oidc, config.trustedProxy, or config.gatewayJwt). Without an access mode, REST/MCP clients already use the main API listener and the API refuses to start with PANOPTES_ACCESS_CLIENT_PORT set." -}}
{{- end -}}
{{- if and .Values.api.mcpPort.enabled (eq (int .Values.api.mcpPort.port) (int .Values.api.port)) -}}
{{- fail "api.mcpPort.port must differ from api.port." -}}
{{- end -}}
{{- if and .Values.postgresql.enabled (or .Values.database.cnpg.create .Values.database.cnpg.existingClusterName) -}}
{{- fail "Cannot combine built-in postgresql.enabled=true with database.cnpg.create or database.cnpg.existingClusterName. Choose one PostgreSQL deployment mode." -}}
{{- end -}}
{{- if and .Values.database.cnpg.create .Values.database.cnpg.existingClusterName -}}
{{- fail "Set either database.cnpg.create=true (chart-managed CNPG Cluster) or database.cnpg.existingClusterName (existing CNPG Cluster), not both." -}}
{{- end -}}
{{- if .Values.postgresql.enabled -}}
{{- if not (regexMatch "^[a-z][a-z0-9_]{0,62}$" .Values.postgresql.database) -}}
{{- fail "postgresql.database must be 1 to 63 lowercase letters, digits, or underscores starting with a letter." -}}
{{- end -}}
{{- if not (regexMatch "^[a-z][a-z0-9_]{0,62}$" .Values.postgresql.username) -}}
{{- fail "postgresql.username must be 1 to 63 lowercase letters, digits, or underscores starting with a letter." -}}
{{- end -}}
{{- end -}}
{{- if .Values.database.cnpg.create -}}
{{- if not (regexMatch "^[a-z][a-z0-9_]{0,62}$" .Values.database.cnpg.database) -}}
{{- fail "database.cnpg.database must be 1 to 63 lowercase letters, digits, or underscores starting with a letter." -}}
{{- end -}}
{{- if not (regexMatch "^[a-z][a-z0-9_]{0,62}$" .Values.database.cnpg.owner) -}}
{{- fail "database.cnpg.owner must be 1 to 63 lowercase letters, digits, or underscores starting with a letter." -}}
{{- end -}}
{{- end -}}
{{- if .Values.api.autoscaling.enabled -}}
{{- if lt (int .Values.api.autoscaling.maxReplicas) (int .Values.api.autoscaling.minReplicas) -}}
{{- fail "api.autoscaling.maxReplicas must be greater than or equal to api.autoscaling.minReplicas." -}}
{{- end -}}
{{- if and (not .Values.api.autoscaling.targetCPUUtilizationPercentage) (not .Values.api.autoscaling.targetMemoryUtilizationPercentage) -}}
{{- fail "api.autoscaling.enabled requires at least one of targetCPUUtilizationPercentage or targetMemoryUtilizationPercentage." -}}
{{- end -}}
{{- end -}}
{{- $gateway := .Values.secrets.modelProviders.litellm -}}
{{- if and $gateway.baseUrl (not $gateway.allowedHosts) (not $gateway.allowRemoteHttps) (not $gateway.allowPrivateNetwork) -}}
{{- fail "secrets.modelProviders.litellm.baseUrl requires allowedHosts with the gateway host name (or allowRemoteHttps). Without it every gateway call is refused." -}}
{{- end -}}
{{- if and $gateway.oidc.brokerUrl (not $gateway.oidc.source) -}}
{{- fail "secrets.modelProviders.litellm.oidc.brokerUrl requires oidc.source (k8s_sa_token_file or gcp_metadata)." -}}
{{- end -}}
{{- $workerIdentity := .Values.worker.serviceAccountName | default (include "panoptes.serviceAccountName" .) -}}
{{- $scannerIdentity := .Values.scanner.serviceAccountName | default (include "panoptes.serviceAccountName" .) -}}
{{- if and $gateway.oidc.brokerUrl (not $gateway.existingSecret) .Values.scanner.enabled .Values.scanner.engines.deepAudit (eq $workerIdentity $scannerIdentity) -}}
{{- fail "Deep audit with secrets.modelProviders.litellm.oidc needs a service account of its own: set scanner.serviceAccountName. A broker can revoke the previous key of an identity, so the Worker and Scanner would take each other's keys away." -}}
{{- end -}}
{{- if and .Values.httpRoute.enabled (eq (len .Values.httpRoute.parentRefs) 0) -}}
{{- fail "httpRoute.enabled requires at least one Gateway reference in httpRoute.parentRefs." -}}
{{- end -}}
{{- if .Values.ingress.mcp.enabled -}}
{{- $mcpHosts := .Values.ingress.mcp.hosts | default .Values.ingress.hosts -}}
{{- if eq (len $mcpHosts) 0 -}}
{{- fail "ingress.mcp.enabled requires at least one host in ingress.mcp.hosts or ingress.hosts." -}}
{{- end -}}
{{- $requiresPublicMcpOptIn := or .Values.config.access.enabled .Values.config.trustedProxy.enabled .Values.config.gatewayJwt.enabled (and .Values.config.oidc.enabled .Values.api.mcpPort.enabled) -}}
{{- if and $requiresPublicMcpOptIn (not .Values.config.publicMcp.enabled) -}}
{{- fail "ingress.mcp.enabled with an active access gateway or separated OIDC client port requires config.publicMcp.enabled=true (otherwise the API rejects /mcp on the public listener with 403)." -}}
{{- end -}}
{{- end -}}
{{- if .Values.edr.enabled -}}
{{- if not (trim (default "" .Values.edr.tokenExistingSecret)) -}}
{{- fail "edr.enabled=true requires edr.tokenExistingSecret referencing a pre-created Kubernetes Secret holding the EDR collector bearer token." -}}
{{- end -}}
{{- end -}}
{{- end }}

{{/*
LiteLLM gateway settings without a secret. The API checks and attests the address that the Worker
and Scanner call, so all three Deployments render the same list.
*/}}
{{- define "panoptes.litellmEnv" -}}
{{- $gateway := .Values.secrets.modelProviders.litellm -}}
{{- $broker := $gateway.oidc -}}
{{- if $gateway.baseUrl }}
- name: PANOPTES_LITELLM_BASE_URL
  value: {{ $gateway.baseUrl | quote }}
{{- end }}
{{- if $gateway.allowedHosts }}
- name: PANOPTES_LITELLM_ALLOWED_HOSTS
  value: {{ $gateway.allowedHosts | quote }}
{{- end }}
{{- if $gateway.model }}
- name: PANOPTES_LITELLM_MODEL
  value: {{ $gateway.model | quote }}
{{- end }}
{{- if $gateway.wireProtocol }}
- name: PANOPTES_LITELLM_WIRE_PROTOCOL
  value: {{ $gateway.wireProtocol | quote }}
{{- end }}
{{- if $gateway.reasoningEffort }}
- name: PANOPTES_LITELLM_REASONING_EFFORT
  value: {{ $gateway.reasoningEffort | quote }}
{{- end }}
{{- if $gateway.tags }}
- name: PANOPTES_LITELLM_TAGS
  value: {{ $gateway.tags | quote }}
{{- end }}
{{- if $gateway.sendSessionId }}
- name: PANOPTES_LITELLM_SEND_SESSION_ID
  value: "true"
{{- end }}
{{- if $gateway.allowPrivateNetwork }}
- name: PANOPTES_LITELLM_ALLOW_PRIVATE_NETWORK
  value: "true"
{{- end }}
{{- if $gateway.allowInsecurePrivateHttp }}
- name: PANOPTES_LITELLM_ALLOW_INSECURE_PRIVATE_HTTP
  value: "true"
{{- end }}
{{- if $gateway.allowRemoteHttps }}
- name: PANOPTES_LITELLM_ALLOW_REMOTE_HTTPS
  value: "true"
{{- end }}
{{- if $gateway.allowZeroCost }}
- name: PANOPTES_LITELLM_ALLOW_ZERO_COST
  value: "true"
{{- end }}
{{- if $broker.brokerUrl }}
- name: PANOPTES_LITELLM_OIDC_BROKER_URL
  value: {{ $broker.brokerUrl | quote }}
- name: PANOPTES_LITELLM_OIDC_SOURCE
  value: {{ $broker.source | quote }}
- name: PANOPTES_LITELLM_OIDC_AUDIENCE
  value: {{ default $broker.brokerUrl $broker.audience | quote }}
{{- if $broker.allowedHosts }}
- name: PANOPTES_LITELLM_OIDC_ALLOWED_HOSTS
  value: {{ $broker.allowedHosts | quote }}
{{- end }}
{{- if eq $broker.source "k8s_sa_token_file" }}
- name: PANOPTES_LITELLM_OIDC_TOKEN_FILE
  value: {{ default "/var/run/secrets/panoptes-gateway/token" $broker.tokenFile | quote }}
{{- end }}
{{- end }}
{{- end }}

{{/*
Whether the Worker and Scanner mount their own service account token for the gateway's broker. The
token names the broker as its audience, so the cluster's API does not accept it.
*/}}
{{- define "panoptes.litellmMountsIdentity" -}}
{{- $broker := .Values.secrets.modelProviders.litellm.oidc -}}
{{- if and $broker.brokerUrl (eq $broker.source "k8s_sa_token_file") (not $broker.tokenFile) -}}
true
{{- end -}}
{{- end }}

{{- define "panoptes.litellmIdentityVolume" -}}
{{- $broker := .Values.secrets.modelProviders.litellm.oidc -}}
- name: gateway-identity
  projected:
    defaultMode: 288
    sources:
      - serviceAccountToken:
          audience: {{ default $broker.brokerUrl $broker.audience | quote }}
          expirationSeconds: {{ $broker.tokenExpirationSeconds }}
          path: token
{{- end }}

{{/*
Whether any gateway or OIDC access mode is active (enables optional separate MCP client port).
*/}}
{{- define "panoptes.hasAccessMode" -}}
{{- if or .Values.config.access.enabled .Values.config.oidc.enabled .Values.config.trustedProxy.enabled .Values.config.gatewayJwt.enabled -}}
true
{{- else -}}
false
{{- end -}}
{{- end }}

{{/*
Whether the API requires outbound HTTPS (TCP 443) egress for remote JWKS/OIDC discovery or explicit opt-in.
*/}}
{{- define "panoptes.apiNeedsExternalHttpsEgress" -}}
{{- if or .Values.networkPolicy.allowExternalHttpsEgress.api .Values.config.access.enabled .Values.config.oidc.enabled .Values.config.gatewayJwt.enabled -}}
true
{{- else -}}
false
{{- end -}}
{{- end }}

{{/*
Shared public-only HTTPS (TCP 443) IPv4 and IPv6 egress blocks excluding private, CGNAT, loopback, and metadata ranges.
When networkPolicy.externalHttpsEgressCidrs is non-empty, emits explicit ipBlock rules instead of broad 0.0.0.0/0 and ::/0.
*/}}
{{- define "panoptes.externalHttpsEgressRules" -}}
- ports:
    - protocol: TCP
      port: 443
  to:
{{- if .Values.networkPolicy.externalHttpsEgressCidrs }}
{{- range .Values.networkPolicy.externalHttpsEgressCidrs }}
    - ipBlock:
        cidr: {{ . | quote }}
{{- end }}
{{- else }}
    - ipBlock:
        cidr: 0.0.0.0/0
        except:
          - 10.0.0.0/8
          - 100.64.0.0/10
          - 127.0.0.0/8
          - 169.254.0.0/16
          - 172.16.0.0/12
          - 192.168.0.0/16
{{- if .Values.networkPolicy.enableIpv6Egress }}
    - ipBlock:
        cidr: ::/0
        except:
          - ::1/128
          - fc00::/7
          - fe80::/10
          - 64:ff9b::/96
          - 100::/64
{{- end }}
{{- end }}
{{- end }}
