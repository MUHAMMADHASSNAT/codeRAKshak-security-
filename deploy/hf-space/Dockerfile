# CodeRakshak API for a Hugging Face Docker Space (free cpu-basic: 2 vCPU, 16 GB RAM).
#
# A Space cannot start Docker containers, so scans run in "hosted" mode: the scanners are child
# processes of the API with memory/CPU/file-size/time limits and a clean environment, inside this
# container. That is weaker than the per-scan, no-network Docker sandbox of a self-hosted setup,
# and every scan is labelled "hosted" in the UI. See docs/deployment.md.
#
# The code is cloned from GitHub at an exact commit (CODERAKSHAK_COMMIT), so what runs here is
# exactly what is in the repository. Set the commit when copying this file to the Space.
FROM python:3.12-slim

ARG CODERAKSHAK_REPO=https://github.com/MUHAMMADHASSNAT/codeRAKshak-security-.git
ARG CODERAKSHAK_COMMIT=main

RUN apt-get update \
    && apt-get install -y --no-install-recommends git curl ca-certificates \
    && rm -rf /var/lib/apt/lists/*

# Gitleaks and OSV-Scanner at pinned versions, checked against the official SHA-256 checksums.
RUN curl -fsSL -o /tmp/gitleaks.tgz \
        https://github.com/gitleaks/gitleaks/releases/download/v8.30.1/gitleaks_8.30.1_linux_x64.tar.gz \
    && echo "551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb  /tmp/gitleaks.tgz" | sha256sum -c - \
    && tar -xzf /tmp/gitleaks.tgz -C /usr/local/bin gitleaks \
    && rm /tmp/gitleaks.tgz \
    && curl -fsSL -o /usr/local/bin/osv-scanner \
        https://github.com/google/osv-scanner/releases/download/v2.8.1/osv-scanner_linux_amd64 \
    && echo "57f5f728d1d2e5fe74c38e9e900d3ce707316b206360cfc3a798eb997d183b1f  /usr/local/bin/osv-scanner" | sha256sum -c - \
    && chmod 0755 /usr/local/bin/gitleaks /usr/local/bin/osv-scanner

# Semgrep in its own virtualenv so its dependencies cannot clash with the API's.
RUN python -m venv /opt/semgrep && /opt/semgrep/bin/pip install --no-cache-dir semgrep==1.190.0

RUN git clone "$CODERAKSHAK_REPO" /app \
    && git -C /app checkout --detach "$CODERAKSHAK_COMMIT" \
    && git -C /app log -1 --format="deployed commit %H" \
    && git -C /app rev-parse HEAD > /app/DEPLOYED_COMMIT \
    && rm -rf /app/.git

WORKDIR /app/backend
RUN pip install --no-cache-dir -r requirements-dev.txt

# Pinned Semgrep rules and the offline vulnerability database (npm + Packagist), fetched at build.
RUN python /app/scanner-image/fetch_rules.py \
    && python /app/scanner-image/fetch_osv_db.py /opt/osv-db

# Linux-only tests (resource limits, process-group kill) run here for real; the build fails if
# they fail.
RUN CR_DATA_DIR=/tmp/test-data python -m pytest -q tests/test_hosted.py tests/test_sandbox.py tests/test_zip_safe.py

RUN useradd -m -u 1000 user && mkdir -p /tmp/coderakshak && chown -R user /tmp/coderakshak
USER user

ENV CR_SANDBOX_MODE=hosted \
    CR_SEMGREP_BIN=/opt/semgrep/bin/semgrep \
    CR_GITLEAKS_BIN=/usr/local/bin/gitleaks \
    CR_OSV_SCANNER_BIN=/usr/local/bin/osv-scanner \
    CR_OSV_DB_DIR=/opt/osv-db \
    CR_RULES_DIR=/app/scanner-image/rules \
    CR_DATA_DIR=/tmp/coderakshak/data \
    CR_DATABASE_URL=sqlite:////tmp/coderakshak/coderakshak.db \
    CR_COOKIE_SECURE=true \
    CR_TRUSTED_PROXY_HOPS=1 \
    CR_SCAN_MEMORY=4g \
    CR_SCAN_TIMEOUT_S=600 \
    PATH=/opt/semgrep/bin:$PATH

EXPOSE 7860
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "7860"]
