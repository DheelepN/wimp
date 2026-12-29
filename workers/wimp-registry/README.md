# WIMP Package Registry Worker (Cloudflare Workers)

Read-only JSON API backed by the immutable GitHub Pages registry index (`https://dheelepn.github.io/wimp/registry/index.json`).
Zero install scripts, zero mutable uploads, zero database required.

Live endpoint: `https://wimp-registry.dsgj1235.workers.dev`

## Endpoints
- `GET /` — registry metadata and package count
- `GET /packages?q=<term>` — list or search declarative `.wsec`/`.wimp` packages
- `GET /packages/<name>` — metadata, capability counts, SHA-256 hash, and raw download URL
- `GET /verify/<name>/<sha256>` — verifies a local file hash against the pinned registry hash

## Deploy (from your personal Cloudflare account)
```bash
cd workers/wimp-registry
npx wrangler deploy
```
