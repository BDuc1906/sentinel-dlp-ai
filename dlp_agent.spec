# -*- mode: python ; coding: utf-8 -*-
from pathlib import Path

block_cipher = None
project_root = Path('.').resolve()

added_files = [
    ('app/theme/dark.qss', 'app/theme'),
    ('resources', 'resources'),
    ('scripts/ocr_win.ps1', 'scripts'),
    ('config.json', '.'),
]

hidden_imports = [
    'sklearn',
    'sklearn.ensemble',
    'sklearn.utils._typedefs',
    'sklearn.neighbors._typedefs',
    'scipy',
    'scipy.special.cython_special',
    'joblib',
    'pypdf',
    'openpyxl',
    'docx',
    'psutil',
    'PySide6',
    'PySide6.QtCore',
    'PySide6.QtGui',
    'PySide6.QtWidgets',
    'agent',
    'agent.sensors',
    'shared',
    'shared.storage',
    'shared.storage.repositories',
    'app',
    'app.ui',
    'app.ui.pages',
    'app.ui.pages.dashboard',
    'app.ui.pages.risk_detection',
    'app.ui.pages.incident_center',
    'app.ui.components',
    'app.ui.dialogs',
    'app.services',
    'app.controllers',
    'app.workers',
    'app.theme',
]

a = Analysis(
    ['run_app.py'],
    pathex=[str(project_root)],
    binaries=[],
    datas=added_files,
    hiddenimports=hidden_imports,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=['tkinter', 'matplotlib', 'streamlit'],
    win_no_prefer_redirects=False,
    win_private_assemblies=False,
    cipher=block_cipher,
    noarchive=False,
)

pyz = PYZ(a.pure, a.zipped_data, cipher=block_cipher)

exe = EXE(
    pyz,
    a.scripts,
    [],
    exclude_binaries=True,
    name='SentinelDLP',
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=True,
    console=False, # Không hiện cửa sổ console đen trên Windows
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
    icon=str(project_root / 'resources' / 'icons' / 'app_icon.ico') if (project_root / 'resources' / 'icons' / 'app_icon.ico').exists() else None,
)

coll = COLLECT(
    exe,
    a.binaries,
    a.zipfiles,
    a.datas,
    strip=False,
    upx=True,
    upx_exclude=[],
    name='SentinelDLP',
)
