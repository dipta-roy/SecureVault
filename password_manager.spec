# -*- mode: python ; coding: utf-8 -*-
# PyInstaller spec file for SecureVault Password Manager
# Single-file executable - targeted PyQt5 + collect_all for cryptography & argon2

import sys
import os
from PyInstaller.utils.hooks import collect_data_files, collect_submodules, collect_all

block_cipher = None

# ------------------------------------------------------------------
# Resolve PyQt5 install location
# ------------------------------------------------------------------
import PyQt5 as _pyqt5
PYQT5_DIR  = os.path.dirname(_pyqt5.__file__)
QT5_DIR    = os.path.join(PYQT5_DIR, 'Qt5')
QT5_BIN    = os.path.join(QT5_DIR, 'bin')

# ------------------------------------------------------------------
# Collect cryptography & argon2 dependencies completely (small size)
# ------------------------------------------------------------------
crypto_datas, crypto_binaries, crypto_hiddenimports = collect_all('cryptography')
argon2_datas, argon2_binaries, argon2_hiddenimports = collect_all('argon2')

# ------------------------------------------------------------------
# Targeted PyQt5 binaries & datas (avoids 50MB Qt3D/WebEngine bloat)
# ------------------------------------------------------------------
NEEDED_QT5_DLLS = [
    'Qt5Core.dll',
    'Qt5Gui.dll',
    'Qt5Widgets.dll',
]

pyqt5_binaries = []
for dll in NEEDED_QT5_DLLS:
    src = os.path.join(QT5_BIN, dll)
    if os.path.isfile(src):
        pyqt5_binaries.append((src, '.'))

NEEDED_PLUGIN_DIRS = ['platforms', 'styles', 'imageformats']
pyqt5_datas = []
for plugin_dir in NEEDED_PLUGIN_DIRS:
    src_dir = os.path.join(QT5_DIR, 'plugins', plugin_dir)
    if os.path.isdir(src_dir):
        pyqt5_datas.append((src_dir, os.path.join('PyQt5', 'Qt5', 'plugins', plugin_dir)))

# Combine datas and binaries
datas = [('logo/SecureVault_logo.ico', 'logo')] + pyqt5_datas + crypto_datas + argon2_datas
binaries = pyqt5_binaries + crypto_binaries + argon2_binaries

# ------------------------------------------------------------------
# Hidden imports
# ------------------------------------------------------------------
hiddenimports = collect_submodules('app') + crypto_hiddenimports + argon2_hiddenimports
hiddenimports.extend([
    'pkgutil',
    'PyQt5',
    'PyQt5.sip',
    'PyQt5.QtCore',
    'PyQt5.QtGui',
    'PyQt5.QtWidgets',
])

# Platform-specific
if sys.platform == 'win32':
    hiddenimports.extend(['win32crypt', 'win32api', 'win32security', 'win32con'])

a = Analysis(
    ['app/main.py'],
    pathex=[PYQT5_DIR, QT5_BIN],
    binaries=binaries,
    datas=datas,
    hiddenimports=hiddenimports,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=['rthook_pyqt5.py'],
    excludes=[
        # Explicitly exclude unused Qt modules to keep the exe small (~10-15MB)
        'PyQt5.Qt3D',
        'PyQt5.QtBluetooth',
        'PyQt5.QtCharts',
        'PyQt5.QtDataVisualization',
        'PyQt5.QtDesigner',
        'PyQt5.QtHelp',
        'PyQt5.QtLocation',
        'PyQt5.QtMultimedia',
        'PyQt5.QtMultimediaWidgets',
        'PyQt5.QtNfc',
        'PyQt5.QtOpenGL',
        'PyQt5.QtPositioning',
        'PyQt5.QtPrintSupport',
        'PyQt5.QtQml',
        'PyQt5.QtQuick',
        'PyQt5.QtQuickWidgets',
        'PyQt5.QtSensors',
        'PyQt5.QtSerialPort',
        'PyQt5.QtSql',
        'PyQt5.QtSvg',
        'PyQt5.QtTest',
        'PyQt5.QtWebChannel',
        'PyQt5.QtWebEngine',
        'PyQt5.QtWebEngineCore',
        'PyQt5.QtWebEngineWidgets',
        'PyQt5.QtWebSockets',
        'PyQt5.QtWebView',
        'PyQt5.QtXml',
        'PyQt5.QtXmlPatterns',
        # Other unused stdlib bloat
        'tkinter',
        'unittest',
        'xmlrpc',
        'pydoc',
        'doctest',
        'difflib',
    ],
    win_no_prefer_redirects=False,
    win_private_assemblies=False,
    cipher=block_cipher,
    noarchive=False,
)

pyz = PYZ(a.pure, a.zipped_data, cipher=block_cipher)

# Single-file -- UPX MUST stay False; it corrupts Qt DLLs
exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.zipfiles,
    a.datas,
    [],
    name='SecureVault',
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,          # NEVER enable UPX for Qt apps
    upx_exclude=[],
    runtime_tmpdir=None,
    console=False,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
    icon='logo/SecureVault_logo.ico',
)

# For macOS, create an app bundle
if sys.platform == 'darwin':
    app = BUNDLE(
        exe,
        name='SecureVault.app',
        icon=None,
        bundle_identifier='com.securevault.passwordmanager',
        info_plist={
            'NSHighResolutionCapable': 'True',
            'LSMinimumSystemVersion': '10.12.0',
        },
    )