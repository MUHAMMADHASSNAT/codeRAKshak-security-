# Deployment

There are two ways to run CodeRakshak. They differ in how strongly scans are isolated.

| | Self-hosted with Docker (full) | Free demo: Hugging Face Space + Vercel |
|---|---|---|
| Sandbox mode | `docker`: a fresh container per tool, `--network none`, read-only, no capabilities, CPU/memory/pids/time limits | `hosted`: child processes with memory, CPU-time, file-size and time limits, clean environment, own process group; **no per-scan network block** |
| Database | PostgreSQL (planned with Docker Compose) | SQLite in temporary storage: **lost when the Space restarts or sleeps** |
| Cost | a Linux machine with Docker | free tiers |

In both modes the uploaded code is only read by the scanners and is never run or installed.

## Free demo deployment

```
browser ──> Vercel (Next.js frontend) ──/api/*──> Hugging Face Space (FastAPI + scanners)
```

The browser only talks to the Vercel site. `next.config.ts` forwards `/api/*` to the Space, so the
session cookie is first-party (`SameSite=Lax`, `Secure`, `HttpOnly`) and no CORS is needed.

### 1. Backend: Hugging Face Docker Space

1. Create a public Docker Space (free `cpu-basic`).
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

### Known limits of the demo

- Scans are queued one at a time, and a scan can take several minutes.
- A Space sleeps after a period without visitors (about 48 h on the free tier). The first visit
  after that waits for it to start, and all accounts and scans are gone.
- Uploads go through Vercel's proxy, which may limit the request body size. Use the GitHub-link
  option for large projects.
