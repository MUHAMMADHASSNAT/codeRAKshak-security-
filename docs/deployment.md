# Deployment

There are two ways to run CodeRakshak. They differ in how strongly scans are isolated.

| | Full: Linux VM with Docker (used for the online version) | Hosted: platform without Docker |
|---|---|---|
| Sandbox mode | `docker`: a fresh container per tool, `--network none`, read-only, no capabilities, CPU/memory/pids/time limits | `hosted`: child processes with memory, CPU-time, file-size and time limits, clean environment, own process group; **no per-scan network block** |
| Where | Oracle Cloud Always Free VM (or any Ubuntu 24.04 machine) | e.g. a Hugging Face Docker Space (now needs a paid PRO account) |

In both modes the uploaded code is only read by the scanners and is never run or installed.

## Online version: Oracle Cloud VM + Vercel

```
browser ──> Vercel (Next.js) ──/api/*──> Caddy (HTTPS) on the VM ──> API (systemd) ──> scanner containers
```

The browser talks only to the Vercel site. `next.config.ts` forwards `/api/*` to the VM, so the
session cookie is first-party (`SameSite=Lax`, `Secure`, `HttpOnly`) and no CORS is needed.

### 1. Create the VM (Oracle Cloud Always Free)

1. Sign up at cloud.oracle.com. The card is only verified; Always Free resources are not charged.
2. Compute → Instances → Create instance:
   - Image: **Canonical Ubuntu 24.04**.
   - Shape: **Ampere VM.Standard.A1.Flex**, 2 OCPU and 12 GB RAM (inside the free limit).
   - Upload your SSH public key, or download the generated key.
3. Networking → the instance's subnet → Security list → add ingress rules for TCP **80** and **443**
   from `0.0.0.0/0`.
4. Note the public IP.

### 2. Install CodeRakshak on the VM

```bash
ssh ubuntu@<public-ip>
curl -fsSLO https://raw.githubusercontent.com/MUHAMMADHASSNAT/codeRAKshak-security-/main/deploy/oracle-vm/setup.sh
sudo bash setup.sh <commit-sha>          # e.g. the latest commit on main
```

`setup.sh` installs Docker, Python and Caddy. It creates a non-root service user and deploys that
exact commit. It downloads the pinned Semgrep rules and the OSV database, builds the scanner image
(amd64 or arm64), opens ports 80/443 and starts everything. The API is then at
`https://<public-ip>.sslip.io` (sslip.io is a free DNS name for the IP, so Caddy can get a
Let's Encrypt certificate). Run it again with a newer commit to update. Running it again also
refreshes the OSV database.

Files: code in `/opt/coderakshak`, data and database in `/var/lib/coderakshak`, settings in
`/etc/coderakshak.env`. Logs: `journalctl -u coderakshak-api -f`.

### 3. Frontend on Vercel

Vercel project from the GitHub repository, root directory `frontend`, environment variables:

- `BACKEND_URL` = `https://<public-ip>.sslip.io`
- `NEXT_PUBLIC_API_URL` = `same-origin`

Vercel redeploys the frontend on every push to `main`.

## Hosted mode (platforms without Docker)

Not used for the online version. It is kept for hosts that cannot start containers.

```
browser ──> Vercel (Next.js frontend) ──/api/*──> Hugging Face Space (FastAPI + scanners)
```

The browser only talks to the Vercel site. `next.config.ts` forwards `/api/*` to the Space, so the
session cookie is first-party (`SameSite=Lax`, `Secure`, `HttpOnly`) and no CORS is needed.

### 1. Backend: Hugging Face Docker Space

1. Create a public Docker Space. Since 2026 this needs a Hugging Face PRO account.
2. Copy `deploy/hf-space/Dockerfile` and `deploy/hf-space/README.md` into it. In the Dockerfile,
   set `ARG CODERAKSHAK_COMMIT=` to the commit you want to deploy (a full SHA, not a branch), so
   the build is reproducible.
3. The build clones that commit and installs Semgrep, Gitleaks and OSV-Scanner (with checksums).
   It downloads the pinned Semgrep rules and the npm + Packagist OSV database, and runs the
   Linux-only tests. The first build takes about 10 minutes.
4. Check: `https://<user>-<space>.hf.space/api/v1/health` should return `{"status":"ok","sandbox_mode":"hosted"}`.

Settings are environment variables in the Dockerfile (`CR_*`; see `.env.example`).
`CR_TRUSTED_PROXY_HOPS=1` makes rate limits use the address that the Space's own proxy saw,
which a client cannot fake.

### 2. Frontend: Vercel

Create a Vercel project from the GitHub repository with:

- Root directory: `frontend`
- Environment variables:
  - `BACKEND_URL` = `https://<user>-<space>.hf.space`
  - `NEXT_PUBLIC_API_URL` = `same-origin`

### Updating

- **Backend:** push to GitHub, then change `CODERAKSHAK_COMMIT` in the Space's Dockerfile. The Space rebuilds.
  Rebuilding also refreshes the OSV database.
- **Frontend:** Vercel redeploys on every push to `main`.

### Known limits of the online version

- The Oracle VM uses SQLite in `/var/lib/coderakshak` (kept across restarts). PostgreSQL is not set up yet.

- Scans are queued one at a time, and a scan can take several minutes.
- A Space sleeps after a period without visitors (about 48 h on the free tier). The first visit
  after that waits for it to start, and all accounts and scans are gone.
- Uploads go through Vercel's proxy, which may limit the request body size. Use the GitHub-link
  option for large projects.
