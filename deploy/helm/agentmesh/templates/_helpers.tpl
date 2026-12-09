{{/*
Expand the name of the chart.
*/}}
{{- define "agentmesh.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" }}
{{- end }}

{{/*
Create a default fully qualified app name.
*/}}
{{- define "agentmesh.fullname" -}}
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
{{- define "agentmesh.chart" -}}
{{- printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" }}
{{- end }}

{{/*
Common labels
*/}}
{{- define "agentmesh.labels" -}}
helm.sh/chart: {{ include "agentmesh.chart" . }}
{{ include "agentmesh.selectorLabels" . }}
{{- if .Chart.AppVersion }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
{{- end }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end }}

{{/*
Selector labels
*/}}
{{- define "agentmesh.selectorLabels" -}}
app.kubernetes.io/name: {{ include "agentmesh.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end }}

{{/*
Create the name of the service account to use
*/}}
{{- define "agentmesh.serviceAccountName" -}}
{{- if .Values.serviceAccount.create }}
{{- default (include "agentmesh.fullname" .) .Values.serviceAccount.name }}
{{- else }}
{{- default "default" .Values.serviceAccount.name }}
{{- end }}
{{- end }}

{{/*
Sidecar container spec
*/}}
{{- define "agentmesh.sidecar" -}}
- name: agentmesh
  image: "{{ .Values.image.repository }}:{{ .Values.image.tag }}"
  imagePullPolicy: {{ .Values.image.pullPolicy }}
  args:
    - --listen=:{{ .Values.proxy.listenPort }}
    - --upstream={{ .Values.proxy.upstreamAddr }}
    - --metrics=:{{ .Values.proxy.metricsPort }}
    - --policies=/policies
    - --log-level={{ .Values.proxy.logLevel }}
    {{- if .Values.proxy.watchPolicies }}
    - --watch-policies=true
    {{- end }}
    {{- if .Values.spiffe.enabled }}
    - --spiffe-socket={{ .Values.spiffe.socketPath }}
    {{- end }}
  ports:
    - name: proxy
      containerPort: {{ .Values.proxy.listenPort }}
      protocol: TCP
    - name: metrics
      containerPort: {{ .Values.proxy.metricsPort }}
      protocol: TCP
  livenessProbe:
    httpGet:
      path: /health
      port: metrics
    initialDelaySeconds: 5
    periodSeconds: 10
  readinessProbe:
    httpGet:
      path: /ready
      port: metrics
    initialDelaySeconds: 3
    periodSeconds: 5
  resources:
    {{- toYaml .Values.resources | nindent 4 }}
  securityContext:
    {{- toYaml .Values.securityContext | nindent 4 }}
  volumeMounts:
    - name: policies
      mountPath: /policies
      readOnly: true
    {{- if .Values.spiffe.enabled }}
    - name: spiffe-socket
      mountPath: /run/spire/sockets
      readOnly: true
    {{- end }}
{{- end }}

{{/*
Policy ConfigMap name
*/}}
{{- define "agentmesh.policyConfigMapName" -}}
{{- if .Values.policies.customPoliciesConfigMap }}
{{- .Values.policies.customPoliciesConfigMap }}
{{- else }}
{{- include "agentmesh.fullname" . }}-policies
{{- end }}
{{- end }}
