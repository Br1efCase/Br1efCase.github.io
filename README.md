# Sentinel static analysis API

The API inspects Java archive contents without executing them. It reports class-file API references, embedded IP/domain/URL indicators, payload-like resources, manifest metadata, and heuristic obfuscation indicators. The `/decompile` route uses the bundled CFR decompiler to return approximate reconstructed Java source.

The scanner does not connect to addresses found in uploaded files, contact reputation services, or intentionally persist uploads. It is not an antivirus verdict, and static analysis cannot confirm runtime behavior or prove a JAR is safe.

## Run locally

Requires Docker Compose:

```sh
docker compose up --build
```

The API listens on `127.0.0.1:8080` from the host:

```powershell
Invoke-RestMethod http://127.0.0.1:8080/health
```

The sample Compose configuration uses an internal Docker network with no external route, a read-only container filesystem, a non-root user, resource limits, and a 20 MiB upload cap. It is intended for local use, not direct public deployment.

## Endpoints

- `GET /health` reports whether analysis and decompilation are configured.
- `POST /scan` accepts a multipart `file` field containing a `.jar` and returns a JSON static-analysis report.
- `POST /decompile` accepts a multipart `file` field and returns a ZIP of reconstructed `.java` source files.

The decompiler has a 45-second timeout, memory cap, class-only sanitized input archive, and output limits. `SENTINEL_CFR_JAR` and `SENTINEL_JAVA` can override the default decompiler and Java executable.

## Browser access and production deployment

The default CORS origin is `https://br1efcase.github.io`. Set `SENTINEL_ALLOWED_ORIGINS` to a comma-separated list of exact frontend origins when testing or deploying. CORS is not authentication.

Before making this API publicly available, add authentication, request rate limiting, per-user quotas, monitoring, HTTPS, and a deployment-specific review of resource limits and file handling. Keep uploaded JARs private and confirm the user's consent before processing them.
