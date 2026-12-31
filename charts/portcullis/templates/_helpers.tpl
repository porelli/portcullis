{{/*
Shared helpers. Every core service is described by a small spec (the
per-service files: a YAML document built with these helpers' values) and
rendered by "portcullis.deployment": one Deployment (replicas 1, Recreate),
its pod hardened the same way for every service (restricted PSA, drop ALL,
no escalation, RuntimeDefault seccomp, read-only root unless compose says
otherwise, memory limit = request = compose mem_limit, probes = compose
healthcheck), labelled with its component and its compose networks.
*/}}

{{- define "portcullis.ns" -}}{{ .Release.Namespace }}{{- end }}

{{/* portcullis.image <root> <service> — images.<service>, by digest only. */}}
{{- define "portcullis.image" -}}
{{- $root := index . 0 -}}{{- $svc := index . 1 -}}
{{- $ref := required (printf "images.%s is required (./portcullis resolves every image to a digest)" $svc) (index $root.Values.images $svc) -}}
{{- if not (regexMatch "^[a-z0-9.-]+(:[0-9]+)?/[a-z0-9._/-]+(:[A-Za-z0-9._-]+)?@sha256:[0-9a-f]{64}$" $ref) -}}
{{- fail (printf "images.%s must be a fully qualified name@sha256:<digest>, got %q" $svc $ref) -}}
{{- end -}}
{{- $ref -}}
{{- end }}

{{/* portcullis.domain — the main domain (required). */}}
{{- define "portcullis.domain" -}}{{ required "domain is required (PORTCULLIS_DOMAIN)" .Values.domain }}{{- end }}

{{/* portcullis.confighash <root> <list of object names> — sha256 over their hashes. */}}
{{- define "portcullis.confighash" -}}
{{- $root := index . 0 -}}
{{- $parts := list -}}
{{- range (index . 1) -}}{{- $parts = append $parts (printf "%s=%s" . (index $root.Values.hashes . | default "")) -}}{{- end -}}
{{- $parts | join "," | sha256sum -}}
{{- end }}

{{/*
portcullis.httpCheck (dict "argv" <argv> "served" <ports>) — the httpGet of
an exec-form HTTP healthcheck as JSON ({} = none; K17): `wget` with only -q,
--spider, -O /dev/null|-, -T <n> and either -O or --spider, or `curl` with
only -f/-s/-S/-L (combined or long), -o /dev/null|-, -m / --max-time <n> and
a fail flag (<n>: 1–5 digits, at most 65535), then a URL
http://127.0.0.1|localhost:<port>[/<printable path>] last, whose port is one
the container serves to others (served: its declared ports, what its
Service carries) — a health endpoint on a loopback-only port stays an exec.
The probe sends the URL's host:port as Host. The Hub's translator
(httpProbe) and tests/k8s_parity.py use the same rule.
*/}}
{{- define "portcullis.httpCheck" -}}
{{- $a := .argv -}}{{- $n := len $a -}}{{- $served := .served | default list -}}
{{- $st := dict "ok" false "bad" false "need" "" -}}
{{- $url := "" -}}
{{- if and (ge $n 2) (has (index $a 0) (list "wget" "curl")) -}}
{{- $url = index $a (sub $n 1) -}}
{{- $wget := eq (index $a 0) "wget" -}}
{{- if not (regexMatch "^http://(127\\.0\\.0\\.1|localhost):[0-9]{1,5}(/[!-~]*)?$" $url) -}}{{- $_ := set $st "bad" true -}}{{- end -}}
{{- range $x := slice $a 1 (sub $n 1) -}}
{{- if eq $st.need "dest" -}}
{{- if not (has $x (list "/dev/null" "-")) -}}{{- $_ := set $st "bad" true -}}{{- end -}}{{- $_ := set $st "need" "" -}}
{{- else if eq $st.need "num" -}}
{{- if not (and (regexMatch "^[0-9]{1,5}$" $x) (le (atoi $x) 65535)) -}}{{- $_ := set $st "bad" true -}}{{- end -}}{{- $_ := set $st "need" "" -}}
{{- else if and $wget (eq $x "-q") -}}
{{- else if and $wget (eq $x "--spider") -}}{{- $_ := set $st "ok" true -}}
{{- else if and $wget (eq $x "-O") -}}{{- $_ := set $st "need" "dest" -}}{{- $_ := set $st "ok" true -}}
{{- else if and (not $wget) (eq $x "-o") -}}{{- $_ := set $st "need" "dest" -}}
{{- else if and $wget (eq $x "-T") -}}{{- $_ := set $st "need" "num" -}}
{{- else if and (not $wget) (has $x (list "-m" "--max-time")) -}}{{- $_ := set $st "need" "num" -}}
{{- else if and (not $wget) (regexMatch "^-[fsSL]+$" $x) -}}{{- if contains "f" $x -}}{{- $_ := set $st "ok" true -}}{{- end -}}
{{- else if and (not $wget) (eq $x "--fail") -}}{{- $_ := set $st "ok" true -}}
{{- else if and (not $wget) (has $x (list "--silent" "--show-error" "--location")) -}}
{{- else -}}{{- $_ := set $st "bad" true -}}
{{- end -}}
{{- end -}}
{{- if ne $st.need "" -}}{{- $_ := set $st "bad" true -}}{{- end -}}
{{- else -}}{{- $_ := set $st "bad" true -}}
{{- end -}}
{{- $port := 0 -}}
{{- if not $st.bad -}}{{- $port = atoi (regexReplaceAll "^http://[^:/]+:([0-9]+).*$" $url "${1}") -}}{{- end -}}
{{- if and $st.ok (not $st.bad) (ge $port 1) (le $port 65535) (has $port $served) -}}
{{- $path := regexReplaceAll "^http://[^/]+" $url "" | default "/" -}}
{{- dict "path" $path "port" $port "host" (regexReplaceAll "^http://([^/]+).*$" $url "${1}") | toJson -}}
{{- else -}}{}{{- end -}}
{{- end }}

{{/* portcullis.probeHandler (dict "argv" <argv> "served" <ports>) — httpGet
(portcullis.httpCheck) or exec. */}}
{{- define "portcullis.probeHandler" -}}
{{- $get := include "portcullis.httpCheck" . | fromJson -}}
{{- if $get.port }}
httpGet:
  path: {{ $get.path | quote }}
  port: {{ $get.port }}
  scheme: HTTP
  httpHeaders:
    - name: Host
      value: {{ $get.host | quote }}
{{- else }}
exec:
  command: {{ toJson .argv }}
{{- end }}
{{- end }}

{{/*
portcullis.probes <healthcheck dict> — compose healthcheck → probes (Task 4's
mapping, K17): the handler is an httpGet for an exec-form HTTP check
(portcullis.httpCheck: no exec per probe), else the exec; readiness every
min(interval, 10) s (the compose intervals are for a docker exec per
check; kubelet keeps the fast cadence), timeoutSeconds = timeout,
failureThreshold = retries; liveness the same with failureThreshold × 2;
start_period → a startupProbe (periodSeconds = start_interval, else that
period; failureThreshold = ceil(start_period / period) + ceil(retries ×
interval / period): the start period plus the retries' time, as Docker
counts it). Never initialDelaySeconds. A CMD-SHELL test runs as ["sh",
"-c", <string>] (always an exec). The Hub's translator and
tests/k8s_parity.py use the same mapping.
*/}}
{{- define "portcullis.probes" -}}
{{- $h := . -}}
{{- $cmd := dict "argv" $h.test "served" ($h.served | default list) -}}
{{- $iv := int $h.interval -}}{{- $to := int $h.timeout -}}{{- $re := int $h.retries -}}
{{- $p := min $iv 10 -}}
readinessProbe:
  {{- /* readyGet {path, port}: readiness is that httpGet instead of the
  test (the HA Traefik: Task 31 fix round 1, M3); liveness and startup stay
  the test. */}}
  {{- /* ready {command, period, timeout, failures}: readiness is that exec
  instead of the test (LLDAP: a login as a user that never exists, which
  needs its database — Task 33b ruling); liveness and startup stay the test. */}}
  {{- if $h.ready }}
  exec:
    command: {{ toJson $h.ready.command }}
  periodSeconds: {{ $h.ready.period }}
  timeoutSeconds: {{ $h.ready.timeout }}
  failureThreshold: {{ $h.ready.failures }}
  {{- else if $h.readyGet }}
  httpGet:
    path: {{ $h.readyGet.path }}
    port: {{ $h.readyGet.port }}
  periodSeconds: 2
  {{- else if $h.serving }}
  {{- /* every 5 s, as before start_interval (Vault's old interval): a new
  active voter joins the Service within seconds of a failover. */}}
  exec:
    command: {{ toJson $h.serving }}
  periodSeconds: 5
  {{- else }}
  {{- include "portcullis.probeHandler" $cmd | nindent 2 }}
  periodSeconds: {{ $p }}
  {{- end }}
  {{- if not $h.ready }}
  timeoutSeconds: {{ $to }}
  {{- /* serving: 5 failures × 5 s, as before (the compose retries are
  Docker's; a voter leaves the Service after 25 s, not sooner). */}}
  failureThreshold: {{ if $h.serving }}5{{ else }}{{ $re }}{{ end }}
  {{- end }}
{{- /* serving [argv] + liveGrace (seconds): readiness and liveness are that
exec instead of the test, readiness every 5 s (5 failures), liveness every 10 s for
liveGrace (the HA Vault voter's vault/serving.sh: Task 31 fix round 2);
startup stays the test. */}}
livenessProbe:
  {{- if $h.serving }}
  exec:
    command: {{ toJson $h.serving }}
  periodSeconds: 10
  timeoutSeconds: {{ $to }}
  failureThreshold: {{ div (int (required "health.liveGrace is required with health.serving" $h.liveGrace)) 10 }}
  {{- else }}
  {{- include "portcullis.probeHandler" $cmd | nindent 2 }}
  periodSeconds: {{ $p }}
  timeoutSeconds: {{ $to }}
  {{- /* liveFailures: a reviewed liveness threshold instead of retries × 2
  (Keycloak: liveness stays 240 s while its compose retries are 5; a
  Postgres failover must not restart it — kube-live delta). */}}
  failureThreshold: {{ $h.liveFailures | default (mul $re 2) }}
  {{- end }}
{{- if $h.startPeriod }}
{{- $si := int ($h.startInterval | default $p) }}
startupProbe:
  {{- include "portcullis.probeHandler" $cmd | nindent 2 }}
  periodSeconds: {{ $si }}
  timeoutSeconds: {{ $to }}
  failureThreshold: {{ add (div (add (int $h.startPeriod) (sub $si 1)) $si) (div (add (mul $re $iv) (sub $si 1)) $si) }}
{{- end }}
{{- end }}

{{/*
portcullis.deployment (dict "root" . "s" <spec>) — the workload of one core
service. Spec keys: name, uid, gid, groups ([gid]), readOnly (default true),
caps ([cap] added after drop ALL), memory (the limit; the request is
portcullis.memRequest's), health (probes dict), env (list of EnvVar),
envFrom, args, command, ports ([{name, port, protocol, hostPort}]), mounts
([VolumeMount]), volumes ([Volume]), nets ([compose network]), egress
(bool), token (bool: the ServiceAccount token, Traefik and the Hub only),
serviceAccount, hostAliases, dnsSearches (dnsConfig.searches), hashes ([object names]), grace (seconds),
extraLabels (map), fsGroup, initContainers ([Container], as given), httpReady ({path, port}: a kube-only readiness
httpGet for an image without a compose healthcheck — distroless —, so helm
--wait and status see a crash loop; readiness only, never liveness;
k8s_parity's delta kind kube-probe).
NEW (HA, Task 19; contract §20.1, spec §6 "Placement"):
  - replicas (default 1): one replica is a Deployment with Recreate; more
    is RollingUpdate (maxUnavailable 0, maxSurge 1: one stays up) and gets
    a PodDisruptionBudget minAvailable 1 (portcullis.pdb) and the spread;
  - spread (ScheduleAnyway | DoNotSchedule): topologySpreadConstraints on
    kubernetes.io/hostname, maxSkew 1 (the stateless gates ScheduleAnyway,
    quorum and data pieces DoNotSchedule, with nodeTaintsPolicy Honor);
    default DoNotSchedule for a StatefulSet with per-replica claims (review
    I1: node-local, pinned where it first lands), ScheduleAnyway for another
    replicated workload, none for one replica;
  - priorityClass (default portcullis-core: ruling I5, every core pod);
  - with ha.enabled, the not-ready / unreachable tolerations at 30 s on
    every pod (contract §3.4: the cluster's default is 300 s);
  - pin (bool): in HA, pinned to the primary site (portcullis.sitePin:
    a required node affinity portcullis.io/site In [ha.primarySite]);
    nodeExpressions ([NodeSelectorRequirement]): a class term, merged into
    the same required term (never replacing it);
  - namespace (default the release's), daemonSet ({nodeSelector}): a
    DaemonSet instead (Traefik on the ingress nodes in HA), RollingUpdate
    maxUnavailable 1 (its hostPorts can't surge);
  - tolerations ([Toleration], plan Task 25: the quorum pieces' third member
    on a small node — Vault's voters, the Sentinels): added after the HA
    ones, in both modes;
  - pdbMinAvailable (default 1): the PodDisruptionBudget's minAvailable
    (a quorum of 3 keeps 2);
  - probes ({readinessProbe, livenessProbe, …}): kube-only probes as given,
    for a shape compose doesn't have (HA's session store and Sentinels).
statefulSet ({replicas, serviceName?, minReadySeconds?, claims: [{name, uid, gid, mode, size?, storageClass?}]}): a
StatefulSet instead (HA's per-replica logs, contract §20.10; Keycloak's and
Alertmanager's stable pod names in HA): `replicas` pods, each with its own
PVC per claim (portcullis-core unless the claim says, the K3 owner
annotations, kept when scaled down or deleted), spread over the nodes, a
claim mounted by its name like a volume; serviceName (default the
component's ClusterIP Service: no per-pod DNS) a headless Service for
per-pod names.
*/}}
{{- define "portcullis.deployment" -}}
{{- $root := .root -}}{{- $s := .s -}}
{{- $ro := true -}}{{- if hasKey $s "readOnly" -}}{{- $ro = $s.readOnly -}}{{- end }}
{{- $sts := $s.statefulSet }}
{{- $ds := $s.daemonSet }}
{{- $n := int ($s.replicas | default 1) }}
{{- if $sts }}{{ $n = int $sts.replicas }}{{ end }}
{{- $spread := $s.spread | default "" }}
{{- /* Review I1: a StatefulSet whose replicas each have a node-local PVC
(portcullis-core) is pinned where it first lands, so it never co-locates:
DoNotSchedule. */}}
{{- if and (not $spread) $sts $sts.claims }}{{ $spread = "DoNotSchedule" }}{{ end }}
{{- if and (not $spread) (or $sts (gt $n 1)) }}{{ $spread = "ScheduleAnyway" }}{{ end }}
{{- $img := include "portcullis.image" (list $root ($s.image | default $s.name)) }}
{{- $pin := include "portcullis.sitePin" (dict "root" $root "s" $s) | trim }}
apiVersion: apps/v1
kind: {{ ternary "DaemonSet" (ternary "StatefulSet" "Deployment" (not (empty $sts))) (not (empty $ds)) }}
metadata:
  name: {{ $s.name }}
  namespace: {{ $s.namespace | default (include "portcullis.ns" $root) }}
  labels:
    app.kubernetes.io/managed-by: portcullis
    portcullis.io/component: {{ $s.name }}
spec:
  {{- if $ds }}
  updateStrategy:
    type: RollingUpdate
    rollingUpdate:
      maxUnavailable: 1
      maxSurge: 0
  {{- else if $sts }}
  replicas: {{ $sts.replicas }}
  {{- /* The ClusterIP Service, not a headless one: no per-pod DNS names (the
  Hub finds the replicas by listing pods, contract §20.10), unless the spec
  names its headless Service (Keycloak's servers, Alertmanager's peers). */}}
  serviceName: {{ $sts.serviceName | default $s.name }}
  podManagementPolicy: Parallel
  {{- with $sts.minReadySeconds }}
  minReadySeconds: {{ . }}
  {{- end }}
  updateStrategy:
    type: RollingUpdate
  persistentVolumeClaimRetentionPolicy:
    whenDeleted: Retain
    whenScaled: Retain
  {{- with $sts.claims }}
  volumeClaimTemplates:
    {{- range . }}
    - metadata:
        name: {{ .name }}
        labels:
          app.kubernetes.io/managed-by: portcullis
          portcullis.io/component: {{ $s.name }}
        annotations:
          portcullis.io/uid: {{ .uid | quote }}
          portcullis.io/gid: {{ .gid | quote }}
          portcullis.io/mode: {{ .mode | quote }}
      spec:
        storageClassName: {{ .storageClass | default "portcullis-core" }}
        accessModes: ["ReadWriteOnce"]
        resources:
          requests:
            storage: {{ .size | default "1Gi" }}
    {{- end }}
  {{- end }}
  {{- else }}
  replicas: {{ $n }}
  strategy:
    {{- if gt $n 1 }}
    type: RollingUpdate
    rollingUpdate:
      maxUnavailable: 0
      maxSurge: 1
    {{- else }}
    type: Recreate
    {{- end }}
  {{- end }}
  selector:
    matchLabels:
      portcullis.io/component: {{ $s.name }}
  template:
    metadata:
      labels:
        portcullis.io/component: {{ $s.name }}
        {{- range $s.nets }}
        portcullis.io/net-{{ . }}: "true"
        {{- end }}
        {{- if $s.egress }}
        portcullis.io/egress: "true"
        {{- end }}
        {{- range $k, $v := ($s.extraLabels | default dict) }}
        {{ $k }}: {{ $v | quote }}
        {{- end }}
      annotations:
        portcullis.io/config-hash: {{ include "portcullis.confighash" (list $root ($s.hashes | default list)) }}
    spec:
      {{- if $s.serviceAccount }}
      serviceAccountName: {{ $s.serviceAccount }}
      {{- end }}
      automountServiceAccountToken: {{ $s.token | default false }}
      enableServiceLinks: false
      {{- /* NEW (HA): every core pod names its class (kube/priorityclasses.yaml;
      ruling I5): portcullis-core, or portcullis-critical where the plan says. */}}
      priorityClassName: {{ $s.priorityClass | default "portcullis-core" }}
      {{- with $s.grace }}
      terminationGracePeriodSeconds: {{ . }}
      {{- end }}
      {{- with $s.hostAliases }}
      hostAliases:
        {{- toYaml . | nindent 8 }}
      {{- end }}
      {{- with $s.dnsSearches }}
      dnsConfig:
        searches: {{ toJson . }}
      {{- end }}
      {{- with $ds }}
      nodeSelector:
        {{- toYaml .nodeSelector | nindent 8 }}
      {{- end }}
      {{- with $pin }}
      affinity:
        {{- . | nindent 8 }}
      {{- end }}
      {{- if or $root.Values.ha.enabled $s.tolerations }}
      tolerations:
        {{- if $root.Values.ha.enabled }}
        {{- /* HA (contract §3.4, §20.1): a pod on a lost node is evicted after
        30 s, not the cluster's 300 s. */}}
        - key: node.kubernetes.io/not-ready
          operator: Exists
          effect: NoExecute
          tolerationSeconds: 30
        - key: node.kubernetes.io/unreachable
          operator: Exists
          effect: NoExecute
          tolerationSeconds: 30
        {{- end }}
        {{- with $s.tolerations }}
        {{- toYaml . | nindent 8 }}
        {{- end }}
      {{- end }}
      {{- if $spread }}
      topologySpreadConstraints:
        - maxSkew: 1
          topologyKey: kubernetes.io/hostname
          whenUnsatisfiable: {{ $spread }}
          {{- if eq $spread "DoNotSchedule" }}
          {{- /* A node this pod can't run on (the small taint) is no empty
          domain: without Honor, 3 replicas on 2 eligible nodes stay Pending. */}}
          nodeTaintsPolicy: Honor
          {{- end }}
          labelSelector:
            matchLabels:
              portcullis.io/component: {{ $s.name }}
      {{- end }}
      securityContext:
        runAsNonRoot: true
        runAsUser: {{ $s.uid }}
        runAsGroup: {{ $s.gid }}
        {{- with $s.groups }}
        supplementalGroups: {{ toJson . }}
        {{- end }}
        {{- with $s.fsGroup }}
        fsGroup: {{ . }}
        fsGroupChangePolicy: OnRootMismatch
        {{- end }}
        seccompProfile:
          type: RuntimeDefault
      {{- with $s.initContainers }}
      initContainers:
        {{- toYaml . | nindent 8 }}
      {{- end }}
      containers:
        - name: {{ $s.name }}
          image: {{ $img }}
          imagePullPolicy: {{ ternary "Never" "IfNotPresent" (hasPrefix "localhost/" $img) }}
          {{- with $s.command }}
          command: {{ toJson . }}
          {{- end }}
          {{- with $s.args }}
          args: {{ toJson . }}
          {{- end }}
          {{- with $s.ports }}
          ports:
            {{- range . }}
            - name: {{ .name }}
              containerPort: {{ .port }}
              protocol: {{ .protocol | default "TCP" }}
              {{- with .hostPort }}
              hostPort: {{ . }}
              {{- end }}
            {{- end }}
          {{- end }}
          {{- with $s.env }}
          env:
            {{- toYaml . | nindent 12 }}
          {{- end }}
          {{- with $s.envFrom }}
          envFrom:
            {{- toYaml . | nindent 12 }}
          {{- end }}
          resources:
            limits:
              memory: {{ $s.memory }}
            requests:
              memory: {{ include "portcullis.memRequest" (list $root $s.name $s.memory) }}
          securityContext:
            allowPrivilegeEscalation: false
            readOnlyRootFilesystem: {{ $ro }}
            capabilities:
              drop: ["ALL"]
              {{- with $s.caps }}
              add: {{ toJson . }}
              {{- end }}
          {{- with $s.health }}
          {{- $served := list }}{{- range $s.ports }}{{- $served = append $served (int .port) }}{{- end }}
          {{- include "portcullis.probes" (merge (dict "served" $served) .) | nindent 10 }}
          {{- end }}
          {{- with $s.probes }}
          {{- toYaml . | nindent 10 }}
          {{- end }}
          {{- with $s.httpReady }}
          readinessProbe:
            httpGet:
              path: {{ .path }}
              port: {{ .port }}
            periodSeconds: 10
            timeoutSeconds: 3
            failureThreshold: 3
          {{- end }}
          {{- with $s.mounts }}
          volumeMounts:
            {{- toYaml . | nindent 12 }}
          {{- end }}
      {{- with $s.volumes }}
      volumes:
        {{- toYaml . | nindent 8 }}
      {{- end }}
{{- if and (not $ds) (ge $n 2) }}
---
{{ include "portcullis.pdb" (list $root $s.name ($s.pdbMinAvailable | default 1)) }}
{{- end }}
{{- end }}

{{/*
portcullis.memRequest <root> <service> <limit> — the memory request (user
ruling 2026-11-19, plan Amendment 2): the measured peak
(values memoryPeakMi) × 1.25, rounded up to 16 Mi, never above the limit;
a service with no measurement requests its limit; values memoryRequestMi
(a reviewed figure) wins over both. The limit stays compose's mem_limit.
*/}}
{{- define "portcullis.memRequest" -}}
{{- $root := index . 0 -}}{{- $lim := index . 2 -}}
{{- $peak := index ($root.Values.memoryPeakMi | default dict) (index . 1) -}}
{{- $fixed := index ($root.Values.memoryRequestMi | default dict) (index . 1) -}}
{{- if $fixed -}}
{{- int $fixed }}Mi
{{- else if $peak -}}
{{- $limMi := 0 -}}
{{- if hasSuffix "Gi" $lim }}{{ $limMi = mul (int (trimSuffix "Gi" $lim)) 1024 }}{{ else if hasSuffix "Mi" $lim }}{{ $limMi = int (trimSuffix "Mi" $lim) }}{{ else }}{{ fail (printf "memory %q: Mi or Gi only" $lim) }}{{ end -}}
{{- $req := mul (int (ceil (divf (mulf (float64 $peak) 1.25) 16.0))) 16 -}}
{{- min $req $limMi }}Mi
{{- else -}}
{{- $lim -}}
{{- end -}}
{{- end }}

{{/*
portcullis.primarySite — ha.primarySite, the primary site (contract
§20.11): fixed to main in this version, so any other value (or none) is
refused at render time. kube_render_values writes main; there is no option.
*/}}
{{- define "portcullis.primarySite" -}}
{{- $p := .Values.ha.primarySite | default "" -}}
{{- if ne $p "main" -}}
{{- fail (printf "ha.primarySite %q: the primary site is main and can't be changed in this version (contract §20.11)" $p) -}}
{{- end -}}
{{- $p -}}
{{- end }}

{{/*
portcullis.sitePin (dict "root" . "s" <spec>) — a pod's affinity (the body
under `affinity:`), contract §20.11. With ha.enabled and `pin: true` it
requires portcullis.io/site In [<ha.primarySite>]: the data and sign-in
pieces run only at the primary site (CNPG, Vault, the Sentinels and
sessions, the Hub, domains, Keycloak, LLDAP, the gates, enroll, mcp-gate,
wg; Longhorn's disks through the node label nodeadm sets). A class term
(`nodeExpressions`, e.g. portcullis.io/class NotIn [small], plan R2) is
merged into the same required term, never replacing it (nodeSelectorTerms
are ORed, a term's expressions ANDed). Without HA, or without `pin`, only
the class term (nothing without one). Never on the Traefik DaemonSet,
frontdoor or nodeadm (tests/k8s_parity.py check_sites).
*/}}
{{- define "portcullis.sitePin" -}}
{{- $root := .root -}}{{- $s := .s -}}
{{- $site := include "portcullis.primarySite" $root -}}
{{- $exprs := list -}}
{{- if and $s.pin $root.Values.ha.enabled -}}
{{- $exprs = append $exprs (dict "key" "portcullis.io/site" "operator" "In" "values" (list $site)) -}}
{{- end -}}
{{- $exprs = concat $exprs ($s.nodeExpressions | default list) -}}
{{- with $exprs }}
nodeAffinity:
  requiredDuringSchedulingIgnoredDuringExecution:
    nodeSelectorTerms:
      - matchExpressions:
          {{- toYaml . | nindent 10 }}
{{- end }}
{{- end }}

{{/*
portcullis.pvc <root> <name> <uid> <gid> <mode> [size] — a core PVC
(StorageClass portcullis-core, kept on uninstall, K3 owner annotations: the
provisioner creates the directory with them; no seed container ever). The
name is portcullis.pvcName's: in HA a replicated one is <name>-r on
portcullis-core-replicated (contract §20.1 "Core volumes").
*/}}
{{- define "portcullis.pvc" -}}
{{- $root := index . 0 -}}
{{- $name := include "portcullis.pvcName" (list $root (index . 1)) -}}
apiVersion: v1
kind: PersistentVolumeClaim
metadata:
  name: {{ $name }}
  namespace: {{ include "portcullis.ns" $root }}
  labels:
    app.kubernetes.io/managed-by: portcullis
  annotations:
    helm.sh/resource-policy: keep
    portcullis.io/uid: {{ index . 2 | quote }}
    portcullis.io/gid: {{ index . 3 | quote }}
    portcullis.io/mode: {{ index . 4 | quote }}
spec:
  storageClassName: {{ ternary "portcullis-core-replicated" "portcullis-core" (ne $name (index . 1)) }}
  accessModes: ["ReadWriteOnce"]
  resources:
    requests:
      storage: {{ if gt (len .) 5 }}{{ index . 5 }}{{ else }}1Gi{{ end }}
{{- end }}

{{/*
portcullis.pvcName <root> <name> — a core PVC's name (contract §20.1 "Core
volumes", preflight P35): hub-state, hub-secrets, hub-backups, domains-data
and wg-data are on the replicated tier in HA, as <name>-r (a PVC's class
is immutable: `ha enable` copies each X into X-r); every other PVC keeps
its name (prometheus-data stays local: Prometheus' history is rebuildable).
The CLI's kube_pvc_name follows the same list.
*/}}
{{- define "portcullis.pvcName" -}}
{{- $n := index . 1 -}}
{{- if and (index . 0).Values.ha.enabled (has $n (list "hub-state" "hub-secrets" "hub-backups" "domains-data" "wg-data")) -}}
{{- $n }}-r
{{- else -}}
{{- $n -}}
{{- end -}}
{{- end }}

{{/* portcullis.items <list of {key, path}> — ConfigMap items for a nested tree. */}}
{{- define "portcullis.items" -}}
{{- range . }}
- key: {{ .key | quote }}
  path: {{ .path | quote }}
{{- end }}
{{- end }}

{{/* portcullis.secretEnv <NAME> <key> [optional] — an env var from the portcullis-env Secret. */}}
{{- define "portcullis.secretEnv" -}}
- name: {{ index . 0 }}
  valueFrom:
    secretKeyRef:
      name: portcullis-env
      key: {{ index . 1 }}
      {{- if gt (len .) 2 }}
      optional: true
      {{- end }}
{{- end }}

{{/* portcullis.keycloakInternal — the URL internal Keycloak clients use (kcinternal, K15). */}}
{{- define "portcullis.keycloakInternal" -}}http://keycloak-internal:8081{{- end }}

{{/* portcullis.svcHost <root> <service> — a core Service's cluster DNS name. */}}
{{- define "portcullis.svcHost" -}}{{ index . 1 }}.{{ (index . 0).Release.Namespace }}.svc.cluster.local{{- end }}

{{/* portcullis.wgEdgePorts — wg's 47 edge container ports (9001–9047, slots 0–46). */}}
{{- define "portcullis.wgEdgePorts" -}}
{{- range $n := until 47 }}
- name: edge-{{ $n }}
  port: {{ add 9001 $n }}
{{- end }}
{{- end }}

{{/*
portcullis.haGate (dict "root" . "s" <spec> "uid" <data owner> "port" <log port> "env" [EnvVar]) — a
gate's HA shape (contract §20.10), changing <spec> in place: a StatefulSet
of ha.gateReplicas with its own `data` PVC per replica (instead of the
shared one), the read-only log port, port-bound (portcullis.io/ingress:
bound: netpol-gate-logs.yaml admits the Hub alone on the log port).
*/}}
{{- define "portcullis.haGate" -}}
{{- $s := .s -}}
{{- if or (lt (int .root.Values.ha.gateReplicas) 1) (gt (int .root.Values.ha.gateReplicas) 16) }}{{ fail "ha.gateReplicas must be 1-16 (the Hub's HUB_GATE_REPLICAS bound)" }}{{ end -}}
{{- $vols := list -}}
{{- range $s.volumes }}{{ if ne .name "data" }}{{ $vols = append $vols . }}{{ end }}{{ end -}}
{{- $_ := set $s "volumes" $vols -}}
{{- /* serviceName: the headless <name>-pods (portcullis.gatePods), Traefik's
servers by replica name (Task 36 ruling R36-1). */ -}}
{{- /* minReadySeconds 15 (R36-8): longer than an ejection (10 s). */ -}}
{{- $_ = set $s "statefulSet" (dict "replicas" (int .root.Values.ha.gateReplicas) "serviceName" (printf "%s-pods" $s.name) "minReadySeconds" 15 "claims" (list (dict "name" "data" "uid" .uid "gid" .root.Values.uids.hub "mode" "0750"))) -}}
{{- $_ = set $s "env" (concat $s.env .env) -}}
{{- $_ = set $s "ports" (append $s.ports (dict "name" "log" "port" .port)) -}}
{{- $_ = set $s "extraLabels" (merge (dict "portcullis.io/ingress" "bound") ($s.extraLabels | default dict)) -}}
{{- end }}

{{/*
portcullis.pdb <root> <name> [minAvailable] — a PodDisruptionBudget keeping
one pod (or minAvailable: a quorum's majority) of a replicated core service
up (HA; only for 2 replicas or more: with one, minAvailable 1 would block
every node drain).
*/}}
{{- define "portcullis.pdb" -}}
{{- $root := index . 0 -}}
apiVersion: policy/v1
kind: PodDisruptionBudget
metadata:
  name: {{ index . 1 }}
  namespace: {{ include "portcullis.ns" $root }}
  labels:
    app.kubernetes.io/managed-by: portcullis
spec:
  minAvailable: {{ if gt (len .) 2 }}{{ index . 2 }}{{ else }}1{{ end }}
  selector:
    matchLabels:
      portcullis.io/component: {{ index . 1 }}
{{- end }}

{{/*
portcullis.pubDocs — the published documents (contract §4 "On Kubernetes:
published documents"): the rows of files/published_docs.json, the byte
copy of the Hub's internal/publish/testdata/published_docs.json (CI
compares it, and tests/published_docs.json, with the Hub's), as a YAML
list. mode stays the row's octal string ("0444"): `int` reads it as octal.
*/}}
{{- define "portcullis.pubDocs" -}}
{{- $rows := .Files.Get "files/published_docs.json" | fromJsonArray -}}
{{- if not $rows }}{{ fail "files/published_docs.json: no rows (the Hub's published_docs.json byte copy)" }}{{ end -}}
{{- toYaml $rows -}}
{{- end }}

{{/*
portcullis.published (dict "root" . "s" <spec>) — a reader of the
published documents, changing <spec> in place: every mount of the spec at
a documents' directory (/hub-data, /vpn-doc) gets one projected volume of
that name holding the reader's rows (each object through items, never
subPath; the document's key and its .rev as .rev-<doc>, with the row's
mode; every source optional: true, so the chart's empty objects and a
withdrawn document are a missing file, never a failed mount), read-only;
and the init container portcullis-bin (the Hub's image by digest) copies
only the hub binary (`hub seed-self /portcullis-bin`, 0555) into an
emptyDir, writable there only, mounted read-only at /portcullis-bin in the
reader, for the Hub's `hub rev <dir> <doc>` exec (§4 "Confirmation").
*/}}
{{- define "portcullis.published" -}}
{{- $root := .root -}}{{- $s := .s -}}
{{- $rows := include "portcullis.pubDocs" $root | fromYamlArray -}}
{{- $vols := $s.volumes -}}
{{- $mounts := list -}}
{{- range $s.mounts -}}
{{- $m := . -}}
{{- $srcs := list -}}
{{- range $rows -}}
{{- if and (eq .mount $m.mountPath) (has $s.name .readers) -}}
{{- $items := list (dict "key" .key "path" .key "mode" (int .mode)) (dict "key" ".rev" "path" (printf ".rev-%s" .doc) "mode" (int .mode)) -}}
{{- $srcs = append $srcs (dict (ternary "secret" "configMap" (eq .kind "secret")) (dict "name" .object "optional" true "items" $items)) -}}
{{- end -}}
{{- end -}}
{{- if $srcs -}}
{{- $vols = append $vols (dict "name" $m.name "projected" (dict "sources" $srcs)) -}}
{{- $mounts = append $mounts (dict "name" $m.name "mountPath" $m.mountPath "readOnly" true) -}}
{{- else -}}
{{- $mounts = append $mounts $m -}}
{{- end -}}
{{- end -}}
{{- $img := include "portcullis.image" (list $root "hub") -}}
{{- $bin := dict "name" "portcullis-bin" "image" $img "imagePullPolicy" (ternary "Never" "IfNotPresent" (hasPrefix "localhost/" $img))
  "command" (list "/usr/local/bin/hub" "seed-self" "/portcullis-bin")
  "resources" (dict "limits" (dict "memory" "192Mi") "requests" (dict "memory" "192Mi"))
  "securityContext" (dict "allowPrivilegeEscalation" false "readOnlyRootFilesystem" true "capabilities" (dict "drop" (list "ALL")))
  "volumeMounts" (list (dict "name" "portcullis-bin" "mountPath" "/portcullis-bin")) -}}
{{- $_ := set $s "initContainers" (prepend ($s.initContainers | default list) $bin) -}}
{{- /* Sizes (e2e-k3s): the copy's page cache counts against the init
container, and 64Mi was OOM-killed writing the 77 MB hub; 192Mi. The
emptyDir outlives a pod sandbox restart, which re-runs the init container:
the old hub plus the new temporary copy (plus one left by a killed copy)
is ~231 MB, so 256Mi (128Mi got the pod evicted). */ -}}
{{- $_ = set $s "volumes" (append $vols (dict "name" "portcullis-bin" "emptyDir" (dict "sizeLimit" "256Mi"))) -}}
{{- $_ = set $s "mounts" (append $mounts (dict "name" "portcullis-bin" "mountPath" "/portcullis-bin" "readOnly" true)) -}}
{{- end }}

{{/*
portcullis.keycloakReplicas — Keycloak's replicas in HA (spec §6): 3 when
the primary site has 3 non-small nodes or more (ha.nonSmallNodesAtPrimary,
preflight P33: Keycloak is pinned there), else 2.
*/}}
{{- define "portcullis.keycloakReplicas" -}}
{{- ternary 3 2 (ge (int .Values.ha.nonSmallNodesAtPrimary) 3) -}}
{{- end }}

{{/*
portcullis.traefikPeer — Traefik as a NetworkPolicy peer of a core-namespace
policy, one list item: its pods in the core namespace, or in HA (plan
Amendment 3, contract §20.1 "Network flows") the DaemonSet's pods in
portcullis-ingress by namespace and app.kubernetes.io/name.
*/}}
{{- define "portcullis.traefikPeer" -}}
{{- if .Values.ha.enabled -}}
- namespaceSelector:
    matchLabels:
      kubernetes.io/metadata.name: {{ .Values.ingressNamespace }}
  podSelector:
    matchLabels:
      app.kubernetes.io/name: traefik
{{- else -}}
- podSelector:
    matchLabels:
      portcullis.io/component: traefik
{{- end -}}
{{- end }}

{{/* portcullis.traefikNets — Traefik's compose networks with a Kubernetes form (traefik.yaml's nets, the VPN ones excepted). */}}
{{- define "portcullis.traefikNets" -}}
{{- toJson (list "portcullis" "portcullis-proxy" "portcullis-auth" "portcullis-certs") -}}
{{- end }}

{{/*
portcullis.nodeRule — router portcullis-node's rule: the main domain's
public nodeadm paths exactly (contract §20.2's GET / POST /node/… routes;
nodeadm answers 404 for any other /node/<file> anyway).
*/}}
{{- define "portcullis.nodeRule" -}}
{{- $paths := list "/node/join.sh" "/node/nodeagent-amd64" "/node/nodeagent-arm64" "/node/v1/nonce" "/node/v1/enrol" "/node/v1/join" "/node/v1/renew" "/node/v1/renew/confirm" "/node/v1/cut-list" "/node/hostcare-amd64" "/node/hostcare-arm64" "/node/v1/hostcare" "/node/v1/hostcare/status" "/node/v1/hostcare/maintenance" "/node/v1/hostcare/off" -}}
{{- $p := list -}}{{- range $paths }}{{- $p = append $p (printf "Path(`%s`)" .) -}}{{- end -}}
Host(`{{ include "portcullis.domain" . }}`) && ({{ join " || " $p }})
{{- end }}

{{/*
portcullis.traefikPeerParam — Traefik as the admission params name it
(<namespace>:<label>=<value>, the CLI's kube_traefik_peer): the Hub's
HUB_TRAEFIK_PEER, the peer of its routed apps' NetworkPolicies (Hub Task
13), so the two can't disagree (k8s_hardening checks them equal).
*/}}
{{- define "portcullis.traefikPeerParam" -}}
{{- if .Values.ha.enabled -}}
{{ .Values.ingressNamespace }}:app.kubernetes.io/name=traefik
{{- else -}}
{{ .Release.Namespace }}:portcullis.io/component=traefik
{{- end -}}
{{- end }}

{{/* portcullis.dnsProvider — dnsProvider, a provider name only (else the render fails: never a credential). */}}
{{- define "portcullis.dnsProvider" -}}
{{- $v := .Values.dnsProvider | default "" | toString -}}
{{- if and $v (not (regexMatch "^[a-z0-9-]{1,32}$" $v)) }}{{ fail "dnsProvider must be a DNS provider's name ([a-z0-9-], at most 32)" }}{{ end -}}
{{- $v -}}
{{- end }}

{{/*
portcullis.pgInstances — the CNPG Cluster's instances (plan Task 23,
preflight P40): 1 without HA; in HA min(3, cnpg.nodesAtPrimary: the
labelled non-small nodes at the primary site, Ready or not — review I1: a
NotReady node never scales Postgres down), at least 1; never below
cnpg.minInstances (the live Cluster's: only `node remove` lowers it).
*/}}
{{- define "portcullis.pgInstances" -}}
{{- $n := 1 -}}
{{- if .Values.ha.enabled -}}{{- $n = max 1 (min 3 (int .Values.cnpg.nodesAtPrimary)) -}}{{- end -}}
{{- max $n (int .Values.cnpg.minInstances) -}}
{{- end }}

{{/* portcullis.pgHost — the CNPG primary's Service (portcullis-pg-rw). */}}
{{- define "portcullis.pgHost" -}}portcullis-pg-rw.{{ .Values.cnpg.namespace }}.svc.cluster.local{{- end }}

{{/*
portcullis.pgImage — the CNPG Cluster's imageName: images.postgres with its
tag (CNPG's webhook refuses a digest without a tag: "can't detect
upgrades"). The CLI resolves pinned refs to name@sha256, so the tag is
kube-images.json's pin, used only when its digest is the resolved one.

The major guard (database upgrades, plan 4 part B): a new major in
spec.imageName starts CloudNativePG's in-place upgrade at once, with no
backup, check or serverName change, so a render never changes the major.
cnpg.dataMajor is the live Cluster's data major (the CLI's
kube_pg_guard_values; 0 = no Cluster yet); cnpg.pinImage, when kube-images.json
names a newer major than the data, is the image the Cluster runs (a
CloudNativePG image by tag@digest), used instead. Any image whose tag's
major isn't dataMajor fails the render: only `./portcullis db upgrade`
moves the major (it patches the Cluster itself, after its checks and
backup).
*/}}
{{- define "portcullis.pgImage" -}}
{{- $ref := include "portcullis.image" (list . "postgres") -}}
{{- $pinned := .Values.cnpg.pinImage | default "" -}}
{{- $out := "" -}}
{{- if $pinned -}}
{{- if not (regexMatch "^ghcr\\.io/cloudnative-pg/postgresql:[0-9]+\\.[0-9]+[a-z0-9.-]*@sha256:[0-9a-f]{64}$" $pinned) -}}
{{- fail (printf "cnpg.pinImage %q isn't a CloudNativePG image by tag@digest" $pinned) -}}
{{- end -}}
{{- $out = $pinned -}}
{{- else if regexMatch ":[A-Za-z0-9._-]+@sha256:" $ref -}}
{{- $out = $ref -}}
{{- else -}}
{{- $pin := (.Files.Get "kube-images.json" | fromJson).images.postgres | default "" -}}
{{- if or (not (contains "@" $ref)) (not (hasSuffix (index (splitList "@" $ref) 1) $pin)) -}}
{{- fail (printf "images.postgres %q isn't kube-images.json's pin %q (the CNPG Cluster needs its tag)" $ref $pin) -}}
{{- end -}}
{{- $out = $pin -}}
{{- end -}}
{{- $dm := .Values.cnpg.dataMajor | default 0 | int -}}
{{- if gt $dm 0 -}}
{{- $m := regexReplaceAll "^[^@]*:([0-9]+)\\..*$" $out "${1}" -}}
{{- if ne $m (toString $dm) -}}
{{- fail (printf "the CNPG Cluster's image %s is PostgreSQL %s but its data is PostgreSQL %d: a major changes only through ./portcullis db upgrade" (index (splitList "@" $out) 0) $m $dm) -}}
{{- end -}}
{{- end -}}
{{- $out -}}
{{- end }}

{{/*
portcullis.sessionArgs — an oauth2-proxy's args (JSON list): its alpha
config, and in HA (plan Task 25) the session store through the Sentinels:
master name portcullis-sessions, the Sentinels through the ClusterIP
Service sessions-sentinel-ready, which lists only ready Sentinels (core
Task 36 ruling R36-16: clients follow readiness, peers follow identity —
VM run 47215407597: oauth2-proxy kept dialing a powered-off node's Sentinel
through the headless per-pod names, whose addresses stay published, and
session saves stalled ~15 s each for ~160 s; its dial timeout, go-redis'
5 s default, isn't configurable in oauth2-proxy v7.15.6). No secret on
argv: the passwords are env (portcullis.sessionEnv).
*/}}
{{- define "portcullis.sessionArgs" -}}
{{- $a := list "--alpha-config=/etc/oauth2-proxy/alpha.yaml" -}}
{{- if .Values.ha.enabled -}}
{{- $a = concat $a (list "--redis-use-sentinel=true" "--redis-sentinel-master-name=portcullis-sessions" "--redis-sentinel-connection-urls=redis://sessions-sentinel-ready:26379") -}}
{{- end -}}
{{- toJson $a -}}
{{- end }}

{{/*
portcullis.sessionEnv <root> <password key> — an oauth2-proxy's session
store env beyond its user and password (YAML list): the store's Service
without HA; in HA the Sentinels' password, from the same key of
portcullis-env (the Sentinels' default user accepts each oauth2-proxy's own
password: oauth2-proxy v7.15.6 sends no Sentinel user name, ha.sh
kube_sessions_ha_sentinel_conf).
*/}}
{{- define "portcullis.sessionEnv" -}}
{{- if (index . 0).Values.ha.enabled }}
- name: OAUTH2_PROXY_REDIS_SENTINEL_PASSWORD
  valueFrom:
    secretKeyRef:
      name: portcullis-env
      key: {{ index . 1 }}
{{- else }}
- name: OAUTH2_PROXY_REDIS_CONNECTION_URL
  value: redis://sessions:6379
{{- end }}
{{- end }}

{{/*
portcullis.gateServers (dict "per" <bool> "c" <component> "port" <port> "ns" <ns> "n" <replicas> "passive" <bool>) —
a gate's Traefik servers (Task 36 ruling R36-1): per (HA, 2 replicas or
more) its replicas by name (<c>-<i>.<c>-pods, the StatefulSet's headless
Service: a lost node's replica is one server), else its one ClusterIP
server and no check (a lone server ejected would leave none). A replica is
ejected by the passive check (one failure ejects it for 10 s, then it is
tried again; R36-5) only where "passive": no unauthenticated request gets a
5xx there (the forwardAuth loopback). Every other service — the
browser-facing ones, where any client can make oauth2-proxy answer 500 and
group-gate 501 (final review I2, measured) and Traefik's passive check
counts every answer >= 500 — ejects by an active check of the replica's own
health path (portcullis.healthPath) every 2 s, which no request can fail.
*/}}
{{- define "portcullis.gateServers" -}}
{{- if .per }}
{{- if .passive }}
passiveHealthCheck:
  failureWindow: 10s
  maxFailedAttempts: 1
{{- else }}
healthCheck:
  path: {{ include "portcullis.healthPath" .c }}
  interval: 2s
  timeout: 1s
{{- end }}
servers:
{{- range $i := until (int .n) }}
  - url: http://{{ $.c }}-{{ $i }}.{{ $.c }}-pods.{{ $.ns }}.svc.cluster.local:{{ $.port }}
{{- end }}
{{- else }}
servers:
  - url: http://{{ .c }}.{{ .ns }}.svc.cluster.local:{{ .port }}
{{- end }}
{{- end }}

{{/*
portcullis.healthPath <component> — the path Traefik's active check reads on
a replica's serving port (final review I2): group-gate's /healthz,
oauth2-proxy's /ping, Keycloak's realm discovery (its health endpoints are on
the management port, which only the kubelet reaches; the discovery document
never reads the directory, so a directory outage keeps the replica in).
*/}}
{{- define "portcullis.healthPath" -}}
{{- get (dict "group-gate" "/healthz" "forward-auth" "/ping" "forward-auth-ext" "/ping" "keycloak" "/realms/portcullis/.well-known/openid-configuration") . -}}
{{- end }}

{{/*
portcullis.gatePods (list <root> <name> <port>) — HA only: the headless
Service <name>-pods of a gate's StatefulSet (ready pods only), whose
per-replica names are Traefik's servers (portcullis.gateServers; Task 36
ruling R36-1). Rendered in HA at every replica count: a StatefulSet's
serviceName is immutable.
*/}}
{{- define "portcullis.gatePods" -}}
{{- $root := index . 0 -}}
{{- if $root.Values.ha.enabled }}
---
apiVersion: v1
kind: Service
metadata:
  name: {{ index . 1 }}-pods
  namespace: {{ $root.Release.Namespace }}
spec:
  clusterIP: None
  selector:
    portcullis.io/component: {{ index . 1 }}
  ports:
    - name: http
      port: {{ index . 2 }}
      targetPort: {{ index . 2 }}
{{- end }}
{{- end }}

{{/*
portcullis.waitProvider (list <root> <domain>) — HA's forward-auth
StatefulSets: an init container that waits (up to 15 min) for the OIDC
issuer's discovery document, so oauth2-proxy, which exits when its
discovery fails, never crash-loops while Keycloak starts: a StatefulSet
with a crash-looping pod fails Helm 4's --wait at once (kstatus "pods have
failed"; Task 36, k3d run 46829828887). The pod's own path (the hostAlias
auth.<d> → Traefik, the CA bundle mount); the pyhelper image's Python
(urllib, the bundle verified; the gate's image has no Python); no secret,
no write.
*/}}
{{- define "portcullis.waitProvider" -}}
{{- $root := index . 0 -}}
{{- $url := printf "https://auth.%s/realms/portcullis/.well-known/openid-configuration" (index . 1) -}}
{{- $py := printf "import ssl, sys, time, urllib.request\nctx = ssl.create_default_context(cafile='/etc/ssl/certs/ca-certificates.crt')\nfor i in range(450):\n    try:\n        with urllib.request.urlopen('%s', timeout=5, context=ctx) as r:\n            if r.status == 200:\n                sys.exit(0)\n    except Exception:\n        pass\n    time.sleep(2)\nprint('the OIDC issuer has no discovery document after 15 min', file=sys.stderr)\nsys.exit(1)\n" $url -}}
{{- toJson (dict "name" "wait-provider" "image" (include "portcullis.image" (list $root "pyhelper")) "imagePullPolicy" "IfNotPresent"
  "command" (list "python3" "-c" $py) "env" (list (dict "name" "PYTHONDONTWRITEBYTECODE" "value" "1"))
  "resources" (dict "limits" (dict "memory" "64Mi") "requests" (dict "memory" "64Mi"))
  "securityContext" (dict "allowPrivilegeEscalation" false "readOnlyRootFilesystem" true "capabilities" (dict "drop" (list "ALL")))
  "volumeMounts" (list (dict "name" "ca" "mountPath" "/etc/ssl/certs" "readOnly" true))) -}}
{{- end }}
