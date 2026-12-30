@echo off
cd /d "%~dp0"
call tools\_python.bat || (pause & exit /b 1)
if "%~1"=="" (echo 사용법: run_cli.bat ^<검사폴더^> [-o report.html] & exit /b 2)
%PY% scan.py %*
