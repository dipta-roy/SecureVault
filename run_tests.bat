@echo off
REM Test runner script for SecureVault Password Manager (Windows)

echo SecureVault Password Manager - Test Suite Runner
echo ================================================
echo.

REM Check Python installation
python --version >nul 2>&1
if errorlevel 1 (
    echo ERROR: Python is not installed or not in PATH.
    echo Please install Python 3.10 or higher.
    pause
    exit /b 1
)

REM Activate virtual environment if available
if exist "venv\Scripts\activate.bat" (
    echo Activating virtual environment...
    call venv\Scripts\activate.bat
) else (
    echo Warning: Virtual environment not found in .\venv. Using system Python.
)

echo.
echo Running automated pytest test suite...
echo -----------------------------------------------
python -m pytest -v

if errorlevel 1 (
    echo.
    echo ================================================
    echo TEST SUITE FAILED! Check error output above.
    echo ================================================
    pause
    exit /b 1
) else (
    echo.
    echo ================================================
    echo ALL TESTS PASSED SUCCESSFULLY!
    echo ================================================
)

echo.
pause
