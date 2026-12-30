@echo off
cd /d "%~dp0"
call tools\_python.bat || (pause & exit /b 1)
start "" %PYW% app.pyw
