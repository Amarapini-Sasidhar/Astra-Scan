# -*- mode: python ; coding: utf-8 -*-
from pathlib import Path
from PyInstaller.utils.hooks import collect_data_files, collect_submodules
import shutil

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
        'playwright',
    ]
)

datas = [
    (str(Path(node_path).resolve()), '.'),
    (str(ICON_PATH), '.'),
    (str(BACKEND_ROOT / ".env"), 'backend'),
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
pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    [],
    exclude_binaries=True,
    name='Astra-Scan',
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=True,
    console=False,
    disable_windowed_traceback=False,
    icon=str(ICON_PATH),
)

coll = COLLECT(
    exe,
    a.binaries,
    a.datas,
    Tree(str(BACKEND_ROOT / 'app'), prefix='backend/app'),
    Tree(str(FRONTEND_ROOT / '.next' / 'standalone'), prefix='frontend_runtime'),
    Tree(str(FRONTEND_ROOT / 'public'), prefix='frontend_runtime/public'),
    Tree(str(FRONTEND_ROOT / '.next' / 'static'), prefix='frontend_runtime/.next/static'),
    strip=False,
    upx=True,
    upx_exclude=[],
    name='Astra-Scan',
)
