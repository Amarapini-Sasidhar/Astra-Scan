@echo off
setlocal
cd /d "%~dp0"
start "" pythonw.exe desktop\launcher.py
exit /b 0
