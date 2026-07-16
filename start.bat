@echo off
setlocal

title Rouyuan OM Platform

cd /d "%~dp0"

echo.
echo ========================================
echo.
echo   Rouyuan Digital OM Platform
echo.
echo ========================================
echo.

set PYTHON_CMD=python
%PYTHON_CMD% --version >nul 2>nul
if not errorlevel 1 goto python_ok

set PYTHON_CMD=py -3
%PYTHON_CMD% --version >nul 2>nul
if errorlevel 1 goto no_python

:python_ok

echo Checking Python dependencies...
%PYTHON_CMD% -c "import fastapi, uvicorn, ping3" >nul 2>nul
if errorlevel 1 goto missing_deps

echo Checking existing service...
%PYTHON_CMD% -c "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=2).status==200 else 1)" >nul 2>nul
if not errorlevel 1 goto already_running

%PYTHON_CMD% -c "import socket,sys; s=socket.socket(); s.settimeout(1); sys.exit(1 if s.connect_ex(('127.0.0.1',8000))==0 else 0)" >nul 2>nul
if errorlevel 1 goto port_busy

echo Starting backend service...
start "Rouyuan OM Backend" cmd /k %PYTHON_CMD% -m uvicorn server:app --host 0.0.0.0 --port 8000

echo Waiting for backend health check...
set WAIT_COUNT=0

:wait_loop
%PYTHON_CMD% -c "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=2).status==200 else 1)" >nul 2>nul
if not errorlevel 1 goto open_page
set /a WAIT_COUNT+=1
if %WAIT_COUNT% GEQ 25 goto backend_failed
timeout /t 1 >nul
goto wait_loop

goto open_page

:already_running
echo Backend is already running.
goto open_page

:open_page
echo Opening dashboard...
start http://127.0.0.1:8000/
echo.
echo Platform started. Keep the backend window open.
echo.
pause
exit /b 0

:no_python
echo [ERROR] Python was not found.
echo Please install Python 3.10+ and enable "Add Python to PATH".
pause
exit /b 1

:missing_deps
echo [ERROR] Required Python packages are missing.
echo Run this command in the project folder:
echo     pip install -r requirements.txt
pause
exit /b 1

:port_busy
echo [ERROR] Port 8000 is already in use, but it is not this platform.
echo Close the program using port 8000 and try again.
pause
exit /b 1

:backend_failed
echo [ERROR] Backend did not become ready.
echo Check the backend command window for Python error messages.
pause
exit /b 1
