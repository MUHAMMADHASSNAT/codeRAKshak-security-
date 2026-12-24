# CodeRakshak scanner image. NOT YET BUILT OR TESTED: Docker is not installed on the dev PC yet.
#
# Build (after `python scanner-image/fetch_rules.py`):
#   docker build -t coderakshak-scanner:dev scanner-image
#
# The backend runs this image with --network none, --read-only, --cap-drop ALL,
# no-new-privileges, a non-root user and CPU/memory/pids/time limits (app/scanning/sandbox.py).
# Rules are baked in at build time, so a scan never needs the network.
FROM semgrep/semgrep:1.190.0

COPY rules/vendor /rules/vendor
COPY rules/custom /rules/custom
RUN chmod -R a+rX /rules

USER 10001:10001
