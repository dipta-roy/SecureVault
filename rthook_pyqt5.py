"""
PyInstaller runtime hook for PyQt5 on Windows.

This hook runs BEFORE any application code and fixes Qt's plugin/library
search paths inside the frozen _MEIPASS bundle. Without this, Qt fails to
locate qwindows.dll (the Windows platform plugin) and raises:
  ModuleNotFoundError: No module named 'PyQt5.QtWidgets'
or a silent crash on QApplication init.
"""
import os
import sys

if getattr(sys, 'frozen', False) and hasattr(sys, '_MEIPASS'):
    # Root of the extracted bundle
    meipass = sys._MEIPASS

    # 1. Add PyQt5/Qt5/bin to PATH so Qt DLLs (Qt5Core.dll etc.) are found
    qt5_bin = os.path.join(meipass, 'PyQt5', 'Qt5', 'bin')
    if os.path.isdir(qt5_bin):
        os.environ['PATH'] = qt5_bin + os.pathsep + os.environ.get('PATH', '')

    # 2. Tell Qt where its plugins live (fixes "could not find platform plugin")
    qt5_plugins = os.path.join(meipass, 'PyQt5', 'Qt5', 'plugins')
    if os.path.isdir(qt5_plugins):
        os.environ['QT_PLUGIN_PATH'] = qt5_plugins

    # 3. Also set QT_QPA_PLATFORM_PLUGIN_PATH for the platform plugin specifically
    platform_plugin = os.path.join(qt5_plugins, 'platforms')
    if os.path.isdir(platform_plugin):
        os.environ['QT_QPA_PLATFORM_PLUGIN_PATH'] = platform_plugin
