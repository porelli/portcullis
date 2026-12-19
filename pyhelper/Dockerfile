# The CLI's Python helpers (scripts/lib/backup.sh, kube.sh, ha.sh,
# lldap_convert.sh): the backup / restore SQLite helpers, the Kubernetes
# helper pods, the HA checks and the LLDAP converter run `python3 -c ...` in
# this image (the gate's image is the Rust binary alone, no Python). The standard
# library only: no pip packages, nothing copied in.
# python:3.15.2-alpine3.24 (the same pin as tests/gate_diff/python/Dockerfile's)
FROM docker.io/library/python:3.15.2-alpine3.24@sha256:0f9552bb28711333da16915ec146f5e6bb44a7fdac9ced15dc17c2e0206346dd
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
# No /data and no /vol here, ever: the helpers mount a volume at /vol
# (BACKUP_PY_MOUNT), and Docker copies an image's mountpoint owner and mode
# onto an EMPTY named volume at every mount. Nobody by default; every
# helper states its uid (the volume owner's). No ENTRYPOINT: callers run
# `python3 -c ...` (Kubernetes helper pods: `sleep`, then exec).
USER 65534:65534
CMD ["python3"]
