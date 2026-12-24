# syntax=docker/dockerfile:1.7
# CodeRakshak scanner image. NOT YET BUILT OR TESTED: Docker is not installed on the dev PC yet.
#
# Build (after `python scanner-image/fetch_rules.py`):
#   docker build -t coderakshak-scanner:dev scanner-image
#
# Contains Semgrep (+ pinned rules), Gitleaks and OSV-Scanner, all at pinned versions; downloads
# are checked against the official SHA-256 checksums. The OSV vulnerability database is NOT baked
# in: it is mounted read-only at /osv-db (see scanner-image/fetch_osv_db.py), so it can be
# updated without rebuilding.
#
# The backend runs this image with --network none, --read-only, --cap-drop ALL,
# no-new-privileges, a non-root user and CPU/memory/pids/time limits (app/scanning/sandbox.py).
FROM semgrep/semgrep:1.190.0

USER root

ADD --checksum=sha256:551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb \
    https://github.com/gitleaks/gitleaks/releases/download/v8.30.1/gitleaks_8.30.1_linux_x64.tar.gz /tmp/gitleaks.tgz
ADD --checksum=sha256:57f5f728d1d2e5fe74c38e9e900d3ce707316b206360cfc3a798eb997d183b1f \
    https://github.com/google/osv-scanner/releases/download/v2.8.1/osv-scanner_linux_amd64 /usr/local/bin/osv-scanner

RUN tar -xzf /tmp/gitleaks.tgz -C /usr/local/bin gitleaks \
    && rm /tmp/gitleaks.tgz \
    && chmod 0755 /usr/local/bin/gitleaks /usr/local/bin/osv-scanner

COPY rules/vendor /rules/vendor
COPY rules/custom /rules/custom
RUN chmod -R a+rX /rules

USER 10001:10001
