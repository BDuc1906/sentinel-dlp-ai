# -*- mode: python ; coding: utf-8 -*-
"""PyInstaller spec đóng gói kép Sentinel DLP AI:
- SentinelDLP.exe (Desktop SOC GUI - PySide6)
- SentinelAgent.exe (Background Endpoint Security Agent)
Cả hai dùng chung thư viện lõi trong `_internal/` giúp tối ưu dung lượng phát hành.
"""
from pathlib import Path

block_cipher = None
project_root = Path('.').resolve()
icon_file = project_root / 'resources' / 'icons' / 'app_icon.ico'
icon_path = str(icon_file) if icon_file.exists() else None

added_files = [
    ('app/theme/dark.qss', 'app/theme'),
    ('resources', 'resources'),
    ('scripts/ocr_win.ps1', 'scripts'),
    ('config.json', '.'),
]

common_hidden_imports = [
    'sklearn',
    'sklearn.ensemble',
    'sklearn.ensemble._iforest',
    'sklearn.utils._typedefs',
    'sklearn.neighbors._typedefs',
    'sklearn.metrics',
    'scipy',
    'scipy.special.cython_special',
    'joblib',
    'numpy',
    'pypdf',
    'openpyxl',
    'docx',
    'PIL',
    'psutil',
    'watchdog',
    'watchdog.observers',
    'watchdog.observers.read_directory_changes',
    'agent',
    'agent.correlator',
    'agent.sensors',
    'ai',
    'ai.harness',
    'ai.harness.context_manager',
    'ai.harness.output_validator',
    'ai.llm',
    'shared',
    'shared.paths',
    'shared.version',
    'shared.storage',
    'shared.storage.repositories',
]

ui_hidden_imports = common_hidden_imports + [
    'PySide6',
    'PySide6.QtCore',
    'PySide6.QtGui',
    'PySide6.QtWidgets',
    'PySide6.QtSvg',
    'eval',
    'eval.synth',
    'eval.ueba_evaluate',
    'eval.validate_mvp',
    'ai.agent',
    'ai.harness.audit_logger',
    'ai.harness.execution_controller',
    'ai.harness.input_validator',
    'ai.harness.policy_engine',
    'ai.harness.runtime',
    'ai.harness.safety_guard',
    'ai.harness.tool_registry',
    'ai.evaluation',
    'updater',
    'updater.integrity_checker',
    'updater.version_checker',
    'updater.update_service',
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
    'run_agent',
]

unused_excludes = [
    'tkinter', 'matplotlib', 'streamlit',
    'pandas', 'pyarrow', 'altair', 'pydeck',
    'tornado', 'IPython', 'jupyter', 'notebook',
]

# 1. Phân tích Desktop Application (SentinelDLP.exe)
a_ui = Analysis(
    ['run_app.py'],
    pathex=[str(project_root)],
    binaries=[],
    datas=added_files,
    hiddenimports=ui_hidden_imports,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=unused_excludes,
    win_no_prefer_redirects=False,
    win_private_assemblies=False,
    cipher=block_cipher,
    noarchive=False,
)

# 2. Phân tích Background Security Agent (SentinelAgent.exe)
a_agent = Analysis(
    ['run_agent.py'],
    pathex=[str(project_root)],
    binaries=[],
    datas=[('scripts/ocr_win.ps1', 'scripts'), ('config.json', '.')],
    hiddenimports=common_hidden_imports,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=unused_excludes + ['PySide6'],
    win_no_prefer_redirects=False,
    win_private_assemblies=False,
    cipher=block_cipher,
    noarchive=False,
)

pyz_ui = PYZ(a_ui.pure, a_ui.zipped_data, cipher=block_cipher)
pyz_agent = PYZ(a_agent.pure, a_agent.zipped_data, cipher=block_cipher)

exe_ui = EXE(
    pyz_ui,
    a_ui.scripts,
    [],
    exclude_binaries=True,
    name='SentinelDLP',
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    console=False,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
    icon=icon_path,
)

exe_agent = EXE(
    pyz_agent,
    a_agent.scripts,
    [],
    exclude_binaries=True,
    name='SentinelAgent',
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    console=False,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
    icon=icon_path,
)

coll = COLLECT(
    exe_ui,
    a_ui.binaries,
    a_ui.zipfiles,
    a_ui.datas,
    exe_agent,
    a_agent.binaries,
    a_agent.zipfiles,
    a_agent.datas,
    strip=False,
    upx=False,
    upx_exclude=[],
    name='SentinelDLP',
)
