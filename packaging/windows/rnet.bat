@echo off
chcp 65001 >nul
rem 脚本在 packaging\windows\ 下，向上找含 pytex.py 的目录作为项目根
set "ROOT="
if exist "%~dp0pytex.py" set "ROOT=%~dp0"
if not defined ROOT if exist "%~dp0..\pytex.py" set "ROOT=%~dp0.."
if not defined ROOT if exist "%~dp0..\..\pytex.py" set "ROOT=%~dp0..\.."
if not defined ROOT ( echo 找不到 pytex.py，请把整个 ZIP 解压后运行 packaging\windows\rnet.bat & pause & exit /b 1 )
cd /d "%ROOT%"
if not exist ".venv\Scripts\python.exe" ( echo 先运行 install.bat & pause & exit /b 1 )
".venv\Scripts\python.exe" pytex.py %*