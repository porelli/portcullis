# The Python gate, kept only as the oracle of the Rust one (ruling R13):
# group-gate.py and its pinned, hashed requirements. Never shipped. This
# FROM is the source of truth for the interpreter the oracle runs in —
# tests/test_group_gate.py (.github/ci/unit-tests-group-gate.sh), the
# oracle vectors and the gate-diff job read it (its behaviour depends on
# the Python version: Task 15 fix 1, C1). Frozen at 3.15.2, the
# interpreter the port and every vector were fitted to, until the follow-up
# PR deletes the oracle: .github/dependabot.yml ignores python here
# (main's Python gate ran 3.15.3 since #171: group-gate/PORTING.md "Python
# version", the accepted difference). pyhelper/Dockerfile is not tied to it.
# python:3.15.2-alpine3.24
FROM docker.io/library/python:3.15.3-alpine3.24@sha256:8dd93c7c85ffa0a934cdbc771f47a0ed90866abb0a0a06ecc3a158764db1d9f1
# Wheels only (no compiler in the image), every file checked against its hash.
COPY requirements.txt /tmp/requirements.txt
RUN pip install --no-cache-dir --root-user-action=ignore --disable-pip-version-check \
      --require-hashes --only-binary=:all: -r /tmp/requirements.txt \
 && rm /tmp/requirements.txt
COPY group-gate.py /app/group-gate.py
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
USER 10003:10003
EXPOSE 8080
CMD ["python3", "-u", "/app/group-gate.py"]
