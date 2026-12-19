# snapshot-sync-hub

Generic, zero-secret GitHub Actions reusable workflow and scripts for generating AI-friendly plain-text code snapshots (`.txt` with Markdown structure) and syncing them to Google Drive via a self-hosted Google Apps Script (GAS) Web App bridge.

> **Security Note**: This repository is intentionally **Public** so both private and public repositories under a personal GitHub Free account can call its reusable workflow. **Never commit secrets, project lists, endpoints, or business logic here.**

## Included Components
- `.github/workflows/sync-snapshot.yml`: Reusable workflow (`workflow_call`)
- `scripts/pack_and_scan.py`: Whitelist packer + high-risk secret scanner + `.snapshot-allowlist` support
- `scripts/upload_snapshot.py`: GAS Web App uploader (JSON body auth, 302 redirect handling, strict JSON `ok: true` verification)
