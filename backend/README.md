# Sentinel static analysis API

The API inspects Java archive contents without executing them. It reports class-file API references, embedded IP/domain/URL indicators, payload-like resources, manifest metadata, and heuristic obfuscation indicators. The decompile route uses the bundled CFR decompiler to return approximate reconstructed Java source.

The scanner does not connect to addresses found in uploaded files, contact reputation services, or intentionally persist uploads. It is not an antivirus verdict, and static analysis cannot confirm runtime behavior or prove a JAR is safe.

## Run locally

Requires Docker Compose:

~~~sh
docker compose up --build
~~~

The API listens on 127.0.0.1:8080 from the host:

~~~powershell
Invoke-RestMethod http://127.0.0.1:8080/health
~~~

The sample Compose configuration uses an internal Docker network with no external route, a read-only container filesystem, a non-root user, resource limits, and a 20 MiB upload cap.

## Render deployment

The repository root contains a render.yaml Blueprint for a free Docker web service. Connect the repository in Render and deploy the Blueprint. Free instances may sleep when idle and have limited CPU and memory. The API applies an in-memory limit of 20 upload requests per client IP per hour; this is not authentication or a production abuse-control system.

## Endpoints

- GET /health reports whether analysis and decompilation are configured.
- POST /scan accepts a multipart file field containing a .jar and returns a JSON static-analysis report.
- POST /decompile accepts a multipart file field and returns a ZIP of reconstructed .java source files.

The decompiler has a 45-second timeout, memory cap, class-only sanitized input archive, and output limits. SENTINEL_CFR_JAR and SENTINEL_JAVA can override the default decompiler and Java executable.

## Browser access and privacy

The default CORS origin is https://br1efcase.github.io. The frontend needs the HTTPS API origin in the sentinel-api meta tag. CORS is not authentication.

Hosted uploads leave the visitor's device and are processed by the hosting provider. Files are held in memory and not intentionally persisted by the application, but do not upload private JARs unless you trust the backend operator. For a production service, add authentication, per-user quotas, monitoring, and a deployment-specific review of resource limits and file handling.
