# Unfit Venuzdonoa — Self-Hosted Update Server

Optional lightweight FastAPI microservice for hosting your own update manifest (`GET /api/v1/manifest.json`).

## Quick Start (Docker)

```bash
docker compose up -d --build
```

Then in **Unfit Venuzdonoa → Settings → Self-Updater**, set your server URL (for example `https://updates.example.com`).
