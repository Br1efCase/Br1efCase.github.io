# Sentinel File Safety

Sentinel performs offline static analysis of Java JAR archives. It inspects class-file references and embedded strings, flags payload-like resources and obfuscation heuristics, and can return approximate Java source reconstructed with CFR.

## What it does (and does not do)

- JARs are inspected as data. Sentinel never runs the uploaded JAR.
- The analyzer does not contact IPs, domains, or URLs found in a JAR and does not query external malware-scanning services.
- Reports show networking API references and embedded network indicators, not verified runtime connections.
- Payload-like resources and API references are leads for review, not proof that a file is dropped or executed.
- CFR output is approximate. Identifier renaming is heuristic and cannot reliably reverse encrypted strings or restore original source.
- A report with no matching indicators is not a clean antivirus verdict.

Uploads are sent to the configured backend over HTTPS, held in memory while processed, and not intentionally persisted by the application. The API accepts JAR files up to 20 MiB and rejects archives exceeding its entry, expanded-size, and class-count limits. Only upload files to a backend you trust.

## Run the backend locally

Requires Docker Compose:

~~~sh
cd backend
docker compose up --build
~~~

The local API is available at http://127.0.0.1:8080. Its Compose network is internal, so the scanner container has no external network route. Check the /health endpoint.

## Render deployment

The repository root contains a render.yaml Blueprint for a free Docker web service. Connect the repository in Render and deploy the Blueprint. Free instances may sleep when idle and have limited CPU and memory. The API applies an in-memory limit of 20 upload requests per client IP per hour, but this is not authentication or a production abuse-control system.

GitHub Pages is static hosting; it cannot host this API. The frontend needs the HTTPS origin of the API in its sentinel-api meta tag before scans work. Hosted uploads leave the visitor's device and are processed by the hosting provider. Do not upload private files unless you trust the backend operator.

## Decompiler

The backend bundles CFR 0.152, an MIT-licensed Java decompiler. Its JAR is pinned and checksum-verified in the Docker build; the license is included in backend/tools/CFR-LICENSE.txt. Decompiled source is approximate, not original source.
