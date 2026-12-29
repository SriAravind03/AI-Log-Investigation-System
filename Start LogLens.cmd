@echo off
setlocal
cd /d "%~dp0" || exit /b 1
if not exist ".venv\Scripts\python.exe" (
    echo Creating a local Python environment for LogLens...
    py -3 -V >nul 2>&1
    if errorlevel 1 (
        python -m venv .venv
    ) else (
        py -3 -m venv .venv
    )
    if errorlevel 1 goto failed
)
".venv\Scripts\python.exe" -c "import sys;sys.exit(sys.version_info < (3,11))"
if errorlevel 1 goto failed
if exist ".venv\installed.txt" (
    fc /b "requirements.txt" ".venv\installed.txt" >nul
    if not errorlevel 1 goto run
)
echo Installing dependencies from requirements.txt...
".venv\Scripts\python.exe" -m pip install -r requirements.txt
if errorlevel 1 goto failed
copy /y "requirements.txt" ".venv\installed.txt" >nul
:run
if /i "%~1"=="--test" goto test
".venv\Scripts\python.exe" app.py
if errorlevel 1 goto failed
exit /b 0
:test
".venv\Scripts\python.exe" -m unittest discover -s tests
exit /b %errorlevel%
:failed
echo LogLens could not start. Check the message above and the Python 3.11+ setup in README.md.
if /i not "%~1"=="--test" pause
exit /b 1
