"""
Unfit Venuzdonoa — Optional Self-Hosted Update Manifest Microservice.
Deployable independently in Docker without touching existing host services.
"""
import os
from fastapi import FastAPI

app = FastAPI(title="Unfit Venuzdonoa Update API", version="1.0.0")


@app.get("/health")
def health():
    return {"status": "ok", "service": "unfit-venuzdonoa-api"}


@app.get("/api/v1/manifest.json")
def manifest():
    return {
        "version": os.getenv("APP_LATEST_VERSION", "1.0.0"),
        "release_notes": os.getenv(
            "APP_RELEASE_NOTES",
            "Latest Unfit Venuzdonoa release with updated YARA & threat feeds.",
        ),
        "download_url": os.getenv(
            "APP_DOWNLOAD_URL",
            "https://github.com/Mist-582/Unfit-Venuzdonoa/releases/latest",
        ),
    }
