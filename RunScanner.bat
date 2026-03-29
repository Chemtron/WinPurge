@echo off
if "%1"=="ELEVATED" goto :run

powershell -Command "Start-Process -FilePath 'cmd.exe' -ArgumentList '/c \"%~f0\" ELEVATED' -Verb RunAs -Wait"
exit /b

:run
powershell.exe -ExecutionPolicy Bypass -File "%~dp0Win11Scanner.ps1"
pause
