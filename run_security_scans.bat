@echo off
echo =========================================
echo SecureVault Code Quality ^& Security Scan
echo =========================================

echo.
echo Activating virtual environment...
if exist "venv\Scripts\activate.bat" (
    call venv\Scripts\activate.bat
) else (
    echo [WARNING] venv\Scripts\activate.bat not found! Scans will run in current Python environment.
)

echo.
echo 1/3 Running Ruff Linter ^& Formatter...
ruff check --fix app/ > ruff_report.txt
if %ERRORLEVEL% EQU 0 (
    echo [OK] Ruff passed!
) else (
    echo [!] Ruff found issues. See ruff_report.txt
)

echo.
echo 2/3 Running MyPy Static Type Check...
mypy app/ > mypy_report.txt
if %ERRORLEVEL% EQU 0 (
    echo [OK] MyPy passed!
) else (
    echo [!] MyPy found issues. See mypy_report.txt
)

echo.
echo 3/3 Running Bandit Security Scan...
bandit -r app/ -ll > bandit_report.txt
if %ERRORLEVEL% EQU 0 (
    echo [OK] Bandit passed!
) else (
    echo [!] Bandit found issues. See bandit_report.txt
)

echo.
echo =========================================
echo All scans complete! Reports generated:
echo - ruff_report.txt
echo - mypy_report.txt
echo - bandit_report.txt
echo =========================================
pause
