---
title: CodeRakshak API
emoji: 🛡️
colorFrom: green
colorTo: gray
sdk: docker
app_port: 7860
pinned: false
short_description: Backend API of CodeRakshak (defensive source-code audit)
---

# CodeRakshak API (demo deployment)

Backend of [CodeRakshak](https://github.com/MUHAMMADHASSNAT/codeRAKshak-security-), a final-year
project that audits PHP and Node.js source code with Semgrep, Gitleaks and OSV-Scanner.
Use it through the web app, not directly.

**Demo limits, stated honestly:**
- Scans run in *hosted* mode: limited child processes inside this container, not a separate
  no-network Docker sandbox per scan. Uploaded code is only read by the scanners, never run.
- The database lives in the container's temporary storage, so accounts and scans are lost when
  the Space restarts or sleeps.
- The vulnerability database is the snapshot taken when this Space was built.
