from fastapi import FastAPI, HTTPException, status

app = FastAPI(
    title="Sentinel Scan API",
    version="0.1.0",
    description="Backend scaffold; malware scanning is not configured.",
)


@app.get("/health")
def health() -> dict[str, str | bool]:
    return {"status": "ok", "scanning_enabled": False}


@app.post("/scan", status_code=status.HTTP_503_SERVICE_UNAVAILABLE)
def scan_not_configured() -> None:
    raise HTTPException(
        status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
        detail="Scanning is not configured. No file was accepted or scanned.",
    )
