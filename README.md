# CodeRakshak

Audits the source code of small PHP and Node.js websites, explains each problem, and (in later
steps) suggests and retests fixes. Defensive source-code analysis only: uploaded code is never run.

**Status: Step 3 in progress.** Done so far:
- ZIP upload → safe extraction → Semgrep scan → results page (Step 2)
- Accounts (register, log in, log out), projects, per-project scan history (Step 3, feature 1)
- Gitleaks (hardcoded secrets) and OSV-Scanner (vulnerable dependencies, offline database),
  merged with Semgrep into one finding list; secrets masked before storage (Step 3, feature 2)
- Scan a public GitHub repository by link; the scanned commit is recorded (Step 3, feature 3)
- Own Semgrep rules for missing CSRF, weak password hashing, unsafe file upload (PHP + JS) and
  PHP file-access path traversal,
  tested on a labelled corpus; see [docs/custom-rules.md](docs/custom-rules.md) (Step 3, feature 4)

The full README, deployment guide and evaluation report come in Step 4.

## Run it (Windows, development)

One-time setup:

```powershell
cd D:\Project\coderakshak
python -m venv .tools-venv; .\.tools-venv\Scripts\pip install semgrep==1.190.0
python scanner-image\fetch_rules.py          # downloads pinned rules (needs internet once)
python scanner-image\fetch_osv_db.py         # downloads the npm + Packagist advisory database (~100 MB)
                                             # to %USERPROFILE%\.coderakshak\tools\osv-db; re-run to refresh
```

Gitleaks and OSV-Scanner (Windows builds, for `local-dev` only; the Docker image downloads its own Linux
builds with pinned checksums). Download from the official GitHub release pages and check the sha256
against the release's checksums file:

- gitleaks 8.30.1: `gitleaks_8.30.1_windows_x64.zip` → `gitleaks.exe`
- osv-scanner 2.8.1: `osv-scanner_windows_amd64.exe` → rename to `osv-scanner.exe`

Put both in `%USERPROFILE%\.coderakshak\tools\bin\`. Then:

```powershell

cd backend
python -m venv .venv; .\.venv\Scripts\pip install -r requirements-dev.txt
cd ..\frontend; npm install
```

Start (two terminals). The database tables are created/updated automatically (Alembic) when the API starts.

```powershell
# Terminal 1: API on http://localhost:8000
cd D:\Project\coderakshak\backend
$env:CR_SANDBOX_MODE="local-dev"
$env:CR_SEMGREP_BIN="D:\Project\coderakshak\.tools-venv\Scripts\semgrep.exe"
$env:CR_GITLEAKS_BIN="$env:USERPROFILE\.coderakshak\tools\bin\gitleaks.exe"
$env:CR_OSV_SCANNER_BIN="$env:USERPROFILE\.coderakshak\tools\bin\osv-scanner.exe"
.\.venv\Scripts\uvicorn app.main:app --port 8000

# Terminal 2: web app on http://localhost:3010  (3010, because 3000 is used by another project)
cd D:\Project\coderakshak\frontend
npm run dev
```

## Tests

```powershell
# Backend: unit + API tests. -m "not slow" skips the two tests that run the real tools (~5 min).
cd backend; .\.venv\Scripts\python -m pytest -m "not slow"
.\.venv\Scripts\python -m pytest -m slow     # needs semgrep, gitleaks, osv-scanner and the OSV database

# Browser test in Microsoft Edge, with both servers running (about 9 minutes on Windows):
cd tests\fixtures
Compress-Archive -Force vulnapp\* $env:TEMP\vulnapp.zip
Get-ChildItem -Force secrets_deps | Compress-Archive -Force -DestinationPath $env:TEMP\secrets_deps.zip
cd ..\..\..\frontend
node e2e\flow.e2e.mjs $env:TEMP\vulnapp.zip $env:TEMP\secrets_deps.zip
# add a real scan of github.com/octocat/Hello-World by link (needs internet):
$env:CR_E2E_GITHUB="1"; node e2e\flow.e2e.mjs $env:TEMP\vulnapp.zip $env:TEMP\secrets_deps.zip
```

## Security of CodeRakshak itself (so far)

| Threat | Defence |
|---|---|
| Malicious ZIP (zip-slip, symlinks, zip bombs, Windows device names/ADS) | `app/ingest/zip_safe.py`, checked before anything is written |
| Huge uploads filling the disk | Body size limit enforced while the request streams in (`app/middleware.py`), before login/CSRF checks |
| Uploaded code run on the server | Never executed; scanned in a no-network Docker container (`docker` mode) |
| Password theft from the database | argon2id hashes; session tokens stored only as sha256 |
| Cross-site request forgery | Per-session CSRF token required on every POST/PATCH/DELETE; SameSite=Lax cookie |
| Session theft by page scripts | httpOnly cookie |
| Password guessing | Rate limit on login/register per IP; same error for unknown e-mail and wrong password |
| Seeing other users' data | Every project/scan lookup checks the owner; others get 404 |
| Uploaded code hiding its own problems | Scanner config files in the upload (`.semgrepignore`, `.gitleaks.toml`, `.gitleaksignore`, `osv-scanner.toml`) are deleted before scanning; `gitleaks:allow` comments are ignored |
| Secrets leaking from CodeRakshak | Secret values found by Gitleaks are replaced with `[MASKED SECRET]` in every snippet and message before anything is saved |
| SSRF through the repository link | Only `https://github.com/<owner>/<repo>` is accepted (names checked against GitHub's rules). The server itself builds the download address on the fixed host `codeload.github.com`, refuses redirects, ignores proxy settings, verifies TLS, and stops at 50 MB / 120 s. The archive then goes through the same safe ZIP checks as an upload |
| Scanner reaching the internet | OSV-Scanner runs `--offline` against a database downloaded beforehand; the container has no network |

## Online demo

Frontend on Vercel, backend on a Hugging Face Docker Space, in the weaker `hosted` sandbox mode.
See [docs/deployment.md](docs/deployment.md) for what that means and how to deploy.

## Sandbox modes

- `docker` (default, required for real use): each scan runs in a fresh container with no network,
  a read-only filesystem, all capabilities dropped, a non-root user and CPU/memory/process/time limits.
- `hosted` (free online demo, where containers cannot be started): the scanners run as child processes
  with memory, CPU-time, file-size and time limits and a clean environment, but **without** a
  per-scan network block. Labelled in the UI.
- `local-dev`: the three scanners run directly on the PC. They only read code, but this is **not isolated**.
  Every scan made this way is stored with `sandbox_mode=local-dev` and shows a red warning in the UI.

## Installing Docker (needed for the real sandbox)

Needs an administrator PowerShell and **two restarts**. Stop any long-running jobs first.

```powershell
wsl --install --no-distribution      # then restart Windows
winget install -e --id Docker.DockerDesktop   # then restart / log in again, start Docker Desktop once
```

This PC has 8 GB RAM, so limit WSL to 4 GB: create `C:\Users\<you>\.wslconfig` with

```
[wsl2]
memory=4GB
processors=2
```

## Known gaps (honest list)

- **Docker is not installed on the dev PC yet**, so the `docker` sandbox mode and
  `scanner-image/Dockerfile` are written but **not yet built or run**. Until then only `local-dev` has been tested.
- The job queue is an in-process thread (one scan at a time). Redis + RQ replaces it once Docker is available.
- SQLite is used for development; PostgreSQL (in Docker Compose) is not yet set up. Migrations are
  written for both, but have only been run on SQLite.
- Rate limits are kept in memory, so they reset when the API restarts and do not work across several
  API processes. They move to Redis with the queue.
- OSV-Scanner checks only lockfiles (`package-lock.json`, `yarn.lock`, `pnpm-lock.yaml`, `composer.lock`).
  A project with `package.json` but no lockfile cannot be checked exactly; the scan shows a note saying so.
  It never installs packages to find out.
- The advisory database is a snapshot (the download time is stored with each scan). Advisories published
  later are missed until `fetch_osv_db.py` is run again.
- GitHub links: public repositories on github.com only (no GitLab/Bitbucket, no private repos, no
  tokens are ever asked for). Git LFS files and submodules are not part of GitHub's archive, so they
  are not scanned. The download is done by the API process, which needs internet; the scanners do not.
- Our CSRF, password-hash, upload and path rules are pattern/taint rules, not data-flow analysis; their limits
  are listed in [docs/custom-rules.md](docs/custom-rules.md).
- Gitleaks finds secrets that match known patterns; a custom-format password in plain code may be missed.
- Semgrep is required (if it fails, the scan fails). If Gitleaks or OSV-Scanner fails, the scan still
  finishes and shows a note saying which check did not run.
- Semgrep on Windows has a fixed ~35–45 s startup delay, so scan times measured on Windows are
  not used in the evaluation.

## Third-party rules

Semgrep rules come from [semgrep/semgrep-rules](https://github.com/semgrep/semgrep-rules) at a pinned
commit (see `scanner-image/fetch_rules.py`), under the Semgrep Rules License v1.0. They are downloaded,
not committed. One vendor rule is left out on purpose and replaced by our own (see
[docs/custom-rules.md](docs/custom-rules.md)). Our own rules are in `scanner-image/rules/custom/`.
