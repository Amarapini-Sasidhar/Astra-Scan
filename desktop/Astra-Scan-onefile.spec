# -*- mode: python ; coding: utf-8 -*-
import os
from pathlib import Path
from PyInstaller.utils.hooks import collect_data_files, collect_submodules
import shutil

# Persistent extraction directory — the onefile extracts here once and
# reuses it on every subsequent launch, so startup is instant after
# the first run.  Stored in %LOCALAPPDATA%\Astra-Scan\_runtime.
_RUNTIME_TMPDIR = str(
    Path(os.getenv('LOCALAPPDATA', str(Path.home()))) / 'Astra-Scan' / '_runtime'
)

ROOT = Path(SPECPATH).resolve().parent
BACKEND_ROOT = ROOT / "backend"
FRONTEND_ROOT = ROOT / "frontend"
ICON_PATH = ROOT / "desktop" / "astra-scan.ico"

node_path = shutil.which('node') or shutil.which('node.exe')
if not node_path:
    raise FileNotFoundError('Node runtime not found on PATH. Install Node.js before building.')

hiddenimports = (
    collect_submodules('app')
    + collect_submodules('uvicorn')
    + collect_submodules('fastapi')
    + collect_submodules('starlette')
    + collect_submodules('pydantic')
    + collect_submodules('pydantic_settings')
    + collect_submodules('httpx')
    + collect_submodules('reportlab')
    + [
        'bs4',
        'psutil',
        'webview',
    ]
)

datas = [
    (str(Path(node_path).resolve()), '.'),
    (str(ICON_PATH), '.'),
]
datas += collect_data_files('reportlab')

binaries = []

a = Analysis(
    [str(ROOT / 'desktop' / 'launcher.py')],
    pathex=[str(BACKEND_ROOT)],
    binaries=binaries,
    datas=datas,
    hiddenimports=hiddenimports,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=[],
    noarchive=False,
    optimize=0,
)
a.datas += Tree(str(BACKEND_ROOT / 'app'), prefix='backend/app')
a.datas += Tree(str(FRONTEND_ROOT / '.next' / 'standalone'), prefix='frontend_runtime')
a.datas += Tree(str(FRONTEND_ROOT / 'public'), prefix='frontend_runtime/public')
a.datas += Tree(str(FRONTEND_ROOT / '.next' / 'static'), prefix='frontend_runtime/.next/static')

pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.zipfiles,
    a.datas,
    [],
    name='Astra-Scan',
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=True,
    upx_exclude=[],
    # Persistent cache: extracted once to AppData, then instant on every
    # subsequent launch — no re-extraction delay.
    runtime_tmpdir=_RUNTIME_TMPDIR,
    console=False,
    disable_windowed_traceback=False,
    icon=str(ICON_PATH),
)
