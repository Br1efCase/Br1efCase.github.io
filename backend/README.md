# Sentinel backend scaffold

This is a minimal, separately hosted API scaffold. **It does not scan files yet.** The `/scan` route intentionally returns HTTP 503; no file is accepted, stored, or sent to a scanner. Do not connect the public page to it until provider integrations, authentication, rate limiting, upload limits, and privacy/consent controls are implemented and tested.

## Local run

Requires Docker Compose:

```sh
docker compose up --build
```

Check the service:

```sh
curl http://127.0.0.1:8080/health
```

The API binds to loopback only for local development. Do not expose it directly to the internet as-is.

## Planned provider work

- **ClamAV:** run a maintained ClamAV daemon in a private network and scan in an isolated worker.
- **OPSWAT MetaDefender Cloud:** call from the backend using a server-side API key.
- **VirusTotal:** call from the backend using a server-side API key. Check its current API terms and whether submitted samples may be shared before enabling this provider.

Never commit credentials. When integrations are implemented, configure keys through the backend host's secret manager. GitHub Pages is static hosting and cannot safely hold API keys or run these scanners.
