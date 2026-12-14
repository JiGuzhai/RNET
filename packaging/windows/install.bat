@echo off
setlocal EnableExtensions
chcp 65001 >nul
rem 脚本在 packaging\windows\ 下，向上找含 pytex.py 的目录作为项目根
set "ROOT="
if exist "%~dp0pytex.py" set "ROOT=%~dp0"
if not defined ROOT if exist "%~dp0..\pytex.py" set "ROOT=%~dp0.."
if not defined ROOT if exist "%~dp0..\..\pytex.py" set "ROOT=%~dp0..\.."
if not defined ROOT (
  echo [错误] 找不到项目文件 pytex.py。
  echo 请把整个 ZIP 解压后，运行 packaging\windows\install.bat。
  goto :fail
)
cd /d "%ROOT%"
title RNET 安装

echo ============================================
echo   RNET Windows 安装
echo ============================================
echo.

rem ---- 1. 检查 Python 3.12+ ----
set "PY="
py -3.12 --version >nul 2>&1
if not errorlevel 1 set "PY=py -3.12"
if not defined PY (
  python --version >nul 2>&1
  if not errorlevel 1 set "PY=python"
)
if not defined PY (
  echo [错误] 没有找到 Python。
  echo 请安装 Python 3.12 或更高版本：https://www.python.org/downloads/windows/
  echo 安装时请勾选 "Add python.exe to PATH"。
  goto :fail
)
%PY% -c "import sys; sys.exit(0 if sys.version_info[:2] >= (3, 12) else 1)" >nul 2>&1
if errorlevel 1 (
  echo [错误] Python 版本太低，需要 3.12+。当前版本：
  %PY% --version
  echo 下载地址：https://www.python.org/downloads/windows/
  goto :fail
)
echo [1/6] Python 检查通过：
%PY% --version

rem ---- 2. 创建虚拟环境 ----
if not exist ".venv\Scripts\python.exe" (
  echo [2/6] 创建虚拟环境 .venv ...
  %PY% -m venv .venv
  if errorlevel 1 goto :fail
) else (
  echo [2/6] 已存在 .venv，跳过创建。
)
set "VPY=.venv\Scripts\python.exe"
if not exist "%VPY%" (
  echo [错误] 虚拟环境不完整，找不到 "%VPY%"
  goto :fail
)

rem ---- 3. 升级 pip ----
echo [3/6] 升级 pip ...
"%VPY%" -m pip install --upgrade pip --index-url https://pypi.org/simple
if errorlevel 1 goto :fail

rem ---- 4. 安装依赖（官方 PyPI） ----
echo [4/6] 安装依赖（官方 PyPI，不使用镜像）...
"%VPY%" -m pip install -r requirements.txt --index-url https://pypi.org/simple
if errorlevel 1 goto :fail

rem ---- 5. 生成 config.json ----
if not exist "config.json" (
  copy /y "config.example.json" "config.json" >nul
  if errorlevel 1 goto :fail
  echo [5/6] 已生成 config.json。
  echo       请用记事本打开 config.json，修改 database.dsn，例如：
  echo       postgres://postgres:你的密码@127.0.0.1:5432/rnet
  echo       保存时选择 UTF-8（无 BOM）。
) else (
  echo [5/6] 已存在 config.json，跳过。
)

echo [6/6] 安装完成。
echo.
echo 下一步（任选其一）：
echo   1) 双击 rnet.bat 进入控制台，先运行 first_setup 配置 LLM；
echo   2) 或在命令行运行：.venv\Scripts\python.exe first_setup.py
echo.
echo 自检：.venv\Scripts\python.exe pytex.py doctor
if /i not "%RNET_NO_PAUSE%"=="1" pause
exit /b 0

:fail
echo.
echo 安装失败，请查看上面的错误信息。
if /i not "%RNET_NO_PAUSE%"=="1" pause
exit /b 1