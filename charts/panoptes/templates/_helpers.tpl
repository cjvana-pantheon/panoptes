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
Database secret name (defaults to <fullname>-db; plaintext passwords are never stored in values.yaml).
*/}}
{{- define "panoptes.databaseSecretName" -}}
{{- default (printf "%s-db" (include "panoptes.fullname" .)) .Values.database.existingSecret }}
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
*/}}
{{- define "panoptes.externalHttpsEgressRules" -}}
- ports:
    - protocol: TCP
      port: 443
  to:
    - ipBlock:
        cidr: 0.0.0.0/0
        except:
          - 10.0.0.0/8
          - 100.64.0.0/10
          - 127.0.0.0/8
          - 169.254.0.0/16
          - 172.16.0.0/12
          - 192.168.0.0/16
    - ipBlock:
        cidr: ::/0
        except:
          - ::1/128
          - fc00::/7
          - fe80::/10
          - ::ffff:0:0/96
          - 64:ff9b::/96
          - 100::/64
{{- end }}
