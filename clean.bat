@echo off
REM Cleanup script for SecureVault Password Manager (Windows)

echo SecureVault Password Manager - Repository Cleanup
echo =================================================
echo.

echo Removing PyInstaller build outputs (build\)...
if exist "build" rmdir /s /q build

echo Removing Pytest cache (.pytest_cache\)...
if exist ".pytest_cache" rmdir /s /q .pytest_cache

echo Removing Security Scan reports and caches...
if exist "ruff_report.txt" del /f /q ruff_report.txt
if exist "mypy_report.txt" del /f /q mypy_report.txt
if exist "bandit_report.txt" del /f /q bandit_report.txt
if exist ".mypy_cache" rmdir /s /q .mypy_cache
if exist ".ruff_cache" rmdir /s /q .ruff_cache

echo Removing Python bytecode files and __pycache__ directories (excluding venv)...
for /d /r . %%d in (__pycache__) do (
    echo %%d | findstr /i "\\venv\\ \\.git\\" >nul
    if errorlevel 1 (
        if exist "%%d" rmdir /s /q "%%d" 2>nul
    )
)

for /r . %%f in (*.pyc *.pyo *.tmp) do (
    echo %%f | findstr /i "\\venv\\ \\.git\\" >nul
    if errorlevel 1 (
        if exist "%%f" del /f /q "%%f" 2>nul
    )
)

echo.
echo =================================================
echo Cleanup complete!
echo =================================================
echo.
pause
