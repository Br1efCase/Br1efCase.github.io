# Sentinel File Safety

Sentinel performs offline static analysis of Java ".jar" archives. It inspects class-file references and embedded strings, flags payload-like resources and obfuscation heuristics, and can return approximate Java source reconstructed with CFR.

## What it does (and does not do)

- JARs are inspected as data. Sentinel never runs the uploaded JAR.
- The analyzer does not contact IPs, domains, or URLs found in a JAR and does not query external malware-scanning services.
- Reports show networking API references and embedded network indicators, not verified runtime connections.
- Payload-like resources and API references are leads for review, not proof that a file is dropped or executed.
- CFR's decompiled output is approximate. Identifier renaming is heuristic and cannot reliably reverse encrypted strings or restore original source.
- A report with no matching indicators is not a clean antivirus verdict.

Uploads are held in memory while the request is processed and are not intentionally persisted. The API accepts ".jar" files up to 20 MiB and rejects archives exceeding its entry, expanded-size, and class-count limits.

## Run the backend locally

Requires Docker Compose:

```sh
cd backend
docker compose up --build
```

The local API is available at `http://127.0.0.1:8080`. Its Compose network is internal, so the scanner container has no external network route. Check `http://127.0.0.1:8080/health`.

## Connect the GitHub Pages frontend

Set the `sentinel-api` meta tag in `index.html` to the HTTPS origin of your hosted backend:

```html
<meta name="sentinel-api" content="https://your-backend.example">
```

Configure `SENTINEL_ALLOWED_ORIGINS` on the backend to the exact frontend origin (comma-separated if needed). The default permits `https://br1efcase.github.io`. A local frontend origin can be added for development.

GitHub Pages is static hosting; it cannot host this API. Do not expose the sample backend publicly as-is. Before public deployment, add authentication, request rate limiting, per-user quotas, monitoring, HTTPS, and a deployment-specific review of upload/resource limits. CORS is not authentication.

## Decompiler

The backend bundles CFR 0.152, an MIT-licensed Java decompiler. Its JAR is pinned and checksum-verified in the Docker build; the license is included in `backend/tools/CFR-LICENSE.txt`. Downloaded source is returned as a ZIP and labeled as approximate output.
