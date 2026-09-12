# Astra-Scan Enterprise Installer

This folder packages the `Copy` project into a Windows installer.

Build order:

1. Build the frontend:
   `npm run build` from `Copy/frontend`
2. Build the onefile executable:
   `python -m PyInstaller --noconfirm --clean desktop\Astra-Scan-onefile.spec` from `Copy`
3. Compile the installer with Inno Setup:
   `iscc installer\Astra-Scan-Enterprise.iss` from `Copy`

Final installer:

`Copy/installer/output/Astra-Scan-Enterprise-Setup.exe`

Notes:

- The installer installs the single-file desktop app under `%LOCALAPPDATA%\Programs\Astra-Scan Enterprise` without requiring admin rights.
- It creates a Start Menu shortcut so Windows Search can find `Astra-Scan Enterprise`.
- It registers a normal Windows uninstall entry in Settings > Apps / Programs and Features.
- Runtime logs are stored under `%LOCALAPPDATA%\Astra-Scan Enterprise\logs`.
- Runtime scan data and reports are stored under the current Windows user's local app data.
- Microsoft Edge WebView2 Runtime is required on the target machine. Most Windows 10/11 systems already include it.
