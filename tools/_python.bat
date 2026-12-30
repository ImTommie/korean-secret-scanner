@echo off
REM 이 PC 에 설치된 Python 3.11 이상을 찾아 PY / PYW 변수에 설정
set "PY="
set "PYW="
where py >nul 2>nul
if %errorlevel%==0 ( set "PY=py -3" & set "PYW=pyw -3" & goto :check )
where python >nul 2>nul
if %errorlevel%==0 ( set "PY=python" & set "PYW=pythonw" & goto :check )
goto :notfound
:check
%PY% -c "import sys, tomllib, tkinter" >nul 2>nul
if %errorlevel%==0 exit /b 0
echo.
echo [오류] Python 3.11 이상 + tkinter 가 필요합니다.
echo        현재 Python 버전:
%PY% --version
echo        python.org 설치 시 'tcl/tk and IDLE' 항목이 체크돼 있어야 합니다.
exit /b 1
:notfound
echo.
echo [오류] Python 을 찾을 수 없습니다.
echo        Python 3.11 이상을 설치하세요. (설치 시 'Add python.exe to PATH' 체크 권장)
exit /b 1
