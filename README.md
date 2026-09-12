# Astra-Scan

Astra-Scan is the separate standalone security product workspace under `Astra-Scan/astrascan`.

This rebuild is intentionally constrained to:
- Python backend and scanner logic
- Next.js frontend for the operator experience
- desktop packaging that can ship as a direct-download portable app

## Standalone direction

The product model is:
- Python request engine
- Python crawler
- Python detector modules
- FastAPI control plane
- desktop shell for a direct-download Windows app

## Borrowed product concepts

We are using public product concepts from ZAP, not copying the whole product:
- passive and active scan split
- scope/context ideas
- scan policy ideas
- managed standalone runtime

## Current state

The fresh separate project now includes:
- native request engine
- same-domain crawler
- active and passive vulnerability detection
- reporting and live operations UI
- desktop runtime scaffolding

## Windows app packaging

For the installer app path:

- Build the frontend in `frontend/` with `npm install && npm run build`.
- Use `desktop/Astra-Scan-onefile.spec` to build `dist/Astra-Scan-OneFile.exe`.
- Use `installer/Astra-Scan-Enterprise.iss` to build a normal Windows installer.
- The installer places the app under `%LOCALAPPDATA%\Programs\Astra-Scan Enterprise`, creates a Start Menu shortcut for Windows Search, and registers a normal uninstall entry.
- The desktop entrypoint is `desktop/launcher.py`, which starts the backend and the bundled frontend standalone server and opens Astra-Scan in a native window via `pywebview`.
- Packaged runtime logs are written under `%LOCALAPPDATA%\Astra-Scan Enterprise\logs`, not beside the installed executable.

Sensitive runtime files are intentionally excluded from packaging:
- `backend/.env`
- `backend/.runtime-data`
- frontend and backend local logs
