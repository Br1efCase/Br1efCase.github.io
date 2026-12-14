# Sentinel File Safety

A GitHub Pages prototype for a future file malware-checking service, with a separate backend scaffold under `backend/`.

## Current status

The public website is still a UI prototype. It does not upload or scan files. The backend `/scan` endpoint intentionally returns `503` until real scanner integrations and safe upload handling are implemented.

## Planned scanner architecture

The backend is intended to orchestrate ClamAV, OPSWAT MetaDefender Cloud, and VirusTotal, then return an individual result for each provider plus an overall status. It is not connected to any provider yet and contains no API keys.

Before enabling uploads, review each provider's terms, quotas, retention, and sample-sharing behavior. Submitting files to external services can disclose them. Keep API keys only in the backend host's secret store—never in this public repository or the GitHub Pages frontend.

## GitHub Pages

The static page is served from `https://Br1efCase.github.io/`. Pages can be configured at **Settings → Pages → Deploy from a branch → `main` → `/(root)`**.
