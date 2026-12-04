@echo off
setlocal
echo Starting Zero Trust IDPS (Demo Mode)...
echo.

cd /d "%~dp0"

set "PY_EXE="
if exist "%LOCALAPPDATA%\Python\pythoncore-3.14-64\python.exe" (
    "%LOCALAPPDATA%\Python\pythoncore-3.14-64\python.exe" -c "import streamlit" >nul 2>&1
    if not errorlevel 1 set "PY_EXE=%LOCALAPPDATA%\Python\pythoncore-3.14-64\python.exe"
)
if not defined PY_EXE (
    python -c "import streamlit" >nul 2>&1
    if not errorlevel 1 set "PY_EXE=python"
)
if not defined PY_EXE (
    py -c "import streamlit" >nul 2>&1
    if not errorlevel 1 set "PY_EXE=py"
)

if not defined PY_EXE (
    echo [ERROR] Python with Streamlit was not found. Run: pip install -r requirements.txt
    pause
    exit /b 1
)

echo Using Python: %PY_EXE%
start "" "http://localhost:8501"
"%PY_EXE%" -m streamlit run app.py

pause
