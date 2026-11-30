{{/*
Structure follows cert-manager's webhook-example chart
(github.com/cert-manager/webhook-example, deploy/example-webhook, commit 55c3655a).
*/}}

{{- define "cert-manager-webhook-paneldns.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" }}
{{- end }}

{{- define "cert-manager-webhook-paneldns.fullname" -}}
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

{{- define "cert-manager-webhook-paneldns.chart" -}}
{{- printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" }}
{{- end }}

{{- define "cert-manager-webhook-paneldns.labels" -}}
helm.sh/chart: {{ include "cert-manager-webhook-paneldns.chart" . }}
{{ include "cert-manager-webhook-paneldns.selectorLabels" . }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end }}

{{- define "cert-manager-webhook-paneldns.selectorLabels" -}}
app.kubernetes.io/name: {{ include "cert-manager-webhook-paneldns.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end }}

{{- define "cert-manager-webhook-paneldns.selfSignedIssuer" -}}
{{ printf "%s-selfsign" (include "cert-manager-webhook-paneldns.fullname" .) }}
{{- end }}

{{- define "cert-manager-webhook-paneldns.rootCAIssuer" -}}
{{ printf "%s-ca" (include "cert-manager-webhook-paneldns.fullname" .) }}
{{- end }}

{{- define "cert-manager-webhook-paneldns.rootCACertificate" -}}
{{ printf "%s-ca" (include "cert-manager-webhook-paneldns.fullname" .) }}
{{- end }}

{{- define "cert-manager-webhook-paneldns.servingCertificate" -}}
{{ printf "%s-webhook-tls" (include "cert-manager-webhook-paneldns.fullname" .) }}
{{- end }}
