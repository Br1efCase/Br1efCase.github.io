import os
import re
import shutil
import time
from collections import defaultdict, deque
from json import dumps
from pathlib import Path

from fastapi import FastAPI, File, HTTPException, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import Response

from .analyzer import AnalysisError, MAX_ARCHIVE_BYTES, analyze_jar
from .decompiler import (
    DecompilationError,
    DecompilerUnavailable,
    DEFAULT_CFR_JAR,
    source_download,
)


MAX_UPLOAD_BYTES = MAX_ARCHIVE_BYTES
MAX_HTTP_BODY_BYTES = MAX_UPLOAD_BYTES + 1024 * 1024
MAX_UPLOAD_REQUESTS_PER_HOUR = 20
UPLOAD_RATE_WINDOW_SECONDS = 60 * 60
DEFAULT_ALLOWED_ORIGINS = "https://br1efcase.github.io"
ALLOWED_ORIGINS = [
    origin.strip()
    for origin in os.environ.get("SENTINEL_ALLOWED_ORIGINS", DEFAULT_ALLOWED_ORIGINS).split(",")
    if origin.strip()
]
_upload_requests = defaultdict(deque)


class UploadTooLarge(Exception):
    pass


class UploadBodyLimitMiddleware:
    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http" or scope.get("path") not in ("/scan", "/decompile"):
            await self.app(scope, receive, send)
            return

        if scope.get("method") == "POST":
            client = scope.get("client")
            client_ip = client[0] if client else "unknown"
            now = time.monotonic()
            requests = _upload_requests[client_ip]
            cutoff = now - UPLOAD_RATE_WINDOW_SECONDS
            while requests and requests[0] <= cutoff:
                requests.popleft()
            if len(requests) >= MAX_UPLOAD_REQUESTS_PER_HOUR:
                retry_after = max(
                    1,
                    int(requests[0] + UPLOAD_RATE_WINDOW_SECONDS - now),
                )
                await self._reject(
                    scope,
                    send,
                    status_code=429,
                    detail="Upload rate limit reached. Try again later.",
                    retry_after=retry_after,
                )
                return
            requests.append(now)

            if len(_upload_requests) > 10000:
                for address, timestamps in list(_upload_requests.items()):
                    while timestamps and timestamps[0] <= cutoff:
                        timestamps.popleft()
                    if not timestamps:
                        del _upload_requests[address]

        headers = dict(scope.get("headers", []))
        try:
            if int(headers.get(b"content-length", b"0")) > MAX_HTTP_BODY_BYTES:
                await self._reject(scope, send)
                return
        except ValueError:
            pass

        received = 0

        async def limited_receive():
            nonlocal received
            message = await receive()
            if message["type"] == "http.request":
                received += len(message.get("body", b""))
                if received > MAX_HTTP_BODY_BYTES:
                    raise UploadTooLarge()
            return message

        try:
            await self.app(scope, limited_receive, send)
        except UploadTooLarge:
            await self._reject(scope, send)

    async def _reject(
        self,
        scope,
        send,
        status_code=413,
        detail="Request exceeds the upload size limit.",
        retry_after=None,
    ):
        body = dumps({"detail": detail}).encode("utf-8")
        response_headers = [
            (b"content-type", b"application/json"),
            (b"content-length", str(len(body)).encode("ascii")),
        ]
        origin = dict(scope.get("headers", [])).get(b"origin", b"").decode("latin-1")
        if origin in ALLOWED_ORIGINS:
            response_headers.append((b"access-control-allow-origin", origin.encode("latin-1")))
            response_headers.append((b"vary", b"Origin"))
        if retry_after is not None:
            response_headers.append((b"retry-after", str(retry_after).encode("ascii")))
        await send({"type": "http.response.start", "status": status_code, "headers": response_headers})
        await send({"type": "http.response.body", "body": body})


app = FastAPI(
    title="Sentinel Static JAR Analyzer",
    version="1.0.0",
    description=(
        "Offline static analysis for Java archives. Uploaded JARs are not executed "
        "or sent to external scanning services."
    ),
)
app.add_middleware(
    CORSMiddleware,
    allow_origins=ALLOWED_ORIGINS,
    allow_credentials=False,
    allow_methods=["GET", "POST"],
    allow_headers=["Content-Type"],
)
app.add_middleware(UploadBodyLimitMiddleware)


def _safe_file_name(name):
    normalized = (name or "uploaded.jar").replace("\\", "/").split("/")[-1]
    normalized = "".join(char for char in normalized if char.isprintable())[:180]
    return normalized or "uploaded.jar"


async def _read_upload(upload):
    chunks = []
    size = 0
    while True:
        chunk = await upload.read(64 * 1024)
        if not chunk:
            break
        size += len(chunk)
        if size > MAX_UPLOAD_BYTES:
            raise HTTPException(
                status_code=413,
                detail="JAR exceeds the 20 MiB upload limit.",
            )
        chunks.append(chunk)
    if not chunks:
        raise HTTPException(status_code=400, detail="The uploaded JAR is empty.")
    return b"".join(chunks)


def _decompiler_ready():
    cfr_path = Path(os.environ.get("SENTINEL_CFR_JAR", str(DEFAULT_CFR_JAR)))
    java = shutil.which(os.environ.get("SENTINEL_JAVA", "java"))
    return cfr_path.is_file() and java is not None


@app.get("/health")
def health():
    return {
        "status": "ok",
        "static_analysis_enabled": True,
        "decompilation_enabled": _decompiler_ready(),
        "external_scanning_services": False,
        "uploaded_files_persisted": False,
    }


@app.post("/scan")
async def scan(file: UploadFile = File(...)):
    file_name = _safe_file_name(file.filename)
    if not file_name.lower().endswith(".jar"):
        raise HTTPException(status_code=415, detail="Upload a .jar file.")
    data = await _read_upload(file)
    try:
        report = analyze_jar(data, file_name)
    except AnalysisError as error:
        raise HTTPException(status_code=422, detail=str(error))
    report["source_download_enabled"] = _decompiler_ready()
    return report


@app.post("/decompile")
async def decompile(file: UploadFile = File(...)):
    file_name = _safe_file_name(file.filename)
    if not file_name.lower().endswith(".jar"):
        raise HTTPException(status_code=415, detail="Upload a .jar file.")
    data = await _read_upload(file)
    try:
        archive, original_name = source_download(data, file_name)
    except AnalysisError as error:
        raise HTTPException(status_code=422, detail=str(error))
    except DecompilerUnavailable as error:
        raise HTTPException(status_code=503, detail=str(error))
    except DecompilationError as error:
        raise HTTPException(status_code=422, detail=str(error))
    output_name = re.sub(r"[^A-Za-z0-9._-]+", "_", Path(original_name).stem)[:100] or "jar"
    return Response(
        content=archive,
        media_type="application/zip",
        headers={
            "Content-Disposition": 'attachment; filename="{0}-decompiled-source.zip"'.format(
                output_name
            )
        },
    )
