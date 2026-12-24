# syntax=docker/dockerfile:1.7
# CodeRakshak scanner image (linux/amd64 and linux/arm64).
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
# Gitleaks and OSV-Scanner for the build machine's architecture, checked against the official
# SHA-256 checksums from their release pages.
FROM alpine:3.20 AS tools
ARG TARGETARCH
RUN set -eu; \
    case "$TARGETARCH" in \
      amd64) GL_ARCH=x64;   GL_SHA=551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb; \
             OSV_SHA=57f5f728d1d2e5fe74c38e9e900d3ce707316b206360cfc3a798eb997d183b1f ;; \
      arm64) GL_ARCH=arm64; GL_SHA=e4a487ee7ccd7d3a7f7ec08657610aa3606637dab924210b3aee62570fb4b080; \
             OSV_SHA=883a9bd165b837e92a745ec87d7a307d663420009f553d1a78415a399a7d63fc ;; \
      *) echo "unsupported architecture: $TARGETARCH" >&2; exit 1 ;; \
    esac; \
    wget -q -O /tmp/gitleaks.tgz "https://github.com/gitleaks/gitleaks/releases/download/v8.30.1/gitleaks_8.30.1_linux_${GL_ARCH}.tar.gz"; \
    echo "$GL_SHA  /tmp/gitleaks.tgz" | sha256sum -c -; \
    tar -xzf /tmp/gitleaks.tgz -C /usr/local/bin gitleaks; \
    wget -q -O /usr/local/bin/osv-scanner "https://github.com/google/osv-scanner/releases/download/v2.8.1/osv-scanner_linux_${TARGETARCH}"; \
    echo "$OSV_SHA  /usr/local/bin/osv-scanner" | sha256sum -c -; \
    chmod 0755 /usr/local/bin/gitleaks /usr/local/bin/osv-scanner

FROM semgrep/semgrep:1.190.0

USER root
COPY --from=tools /usr/local/bin/gitleaks /usr/local/bin/osv-scanner /usr/local/bin/

COPY rules/vendor /rules/vendor
COPY rules/custom /rules/custom
RUN chmod -R a+rX /rules

USER 10001:10001
