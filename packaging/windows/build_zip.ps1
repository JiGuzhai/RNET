<#
  RNET Windows ZIP 打包脚本（可复现）

  用法:
    powershell -ExecutionPolicy Bypass -File packaging\windows\build_zip.ps1 -Version 0.1.0

  产物:
    E:\RNET\dist\RNET-<Version>-win64.zip

  步骤:
    1. git archive HEAD 导出干净源码（天然不含未跟踪文件，也就没有 .venv/data/weap/bin）
    2. 把 RNET使用手册.docx、INSTALL.txt 放进包根目录
    3. 校验禁止目录
    4. Deflate 压缩并输出文件清单 / SHA256
#>
param(
    [string]$Version = "0.1.0"
)

$ErrorActionPreference = "Stop"

$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$root = Split-Path -Parent (Split-Path -Parent $here)
$dist = Join-Path (Split-Path -Parent $root) "dist"

if (-not (Test-Path -LiteralPath $dist)) {
    New-Item -ItemType Directory -Path $dist | Out-Null
}
$zip = Join-Path $dist ("RNET-$Version-win64.zip")
$tmp = Join-Path $env:TEMP ("rnet-zip-" + [guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $tmp | Out-Null

try {
    Push-Location $root

    # 1) 干净源码：只导出 git 跟踪的内容
    $tar = Join-Path $tmp "src.tar"
    git archive --format=tar -o $tar HEAD --prefix=RNET/ 2>$null
    if ($LASTEXITCODE -ne 0) { throw "git archive 失败（HEAD 必须可导出）" }
    tar -x -f $tar -C $tmp
    if ($LASTEXITCODE -ne 0) { throw "tar 解包失败" }
    Remove-Item $tar -Force

    $pkgRoot = Join-Path $tmp "RNET"
    if (-not (Test-Path -LiteralPath $pkgRoot)) { throw "导出目录不存在: $pkgRoot" }

    # 2) 手册与安装说明
    foreach ($name in @("RNET使用手册.docx", "INSTALL.txt")) {
        $srcFile = Join-Path $here $name
        if (-not (Test-Path -LiteralPath $srcFile)) { throw "缺少打包素材: $srcFile" }
        Copy-Item -LiteralPath $srcFile -Destination (Join-Path $pkgRoot $name) -Force
    }

    # 3) 校验禁止目录/文件
    $forbidden = Get-ChildItem -LiteralPath $pkgRoot -Recurse -Force | Where-Object {
        $_.Name -in @(".git", ".venv", "data", "__pycache__", "config.json", "install.log")
            -or $_.FullName -like "*\weap\bin\*"
    }
    if ($forbidden) {
        throw ("压缩包包含禁止内容: " + ($forbidden.FullName -join ", "))
    }

    # 4) 压缩（Deflate）
    if (Test-Path -LiteralPath $zip) { Remove-Item -LiteralPath $zip -Force }
    Compress-Archive -Path (Join-Path $pkgRoot "*") -DestinationPath $zip -CompressionLevel Optimal

    $file = Get-Item -LiteralPath $zip
    $hash = (Get-FileHash -LiteralPath $zip -Algorithm SHA256).Hash
    $files = @(Get-ChildItem -LiteralPath $pkgRoot -Recurse -File)
    $dirs = @(Get-ChildItem -LiteralPath $pkgRoot -Recurse -Directory)

    Write-Host ""
    Write-Host "== 包内顶层 =="
    Get-ChildItem -LiteralPath $pkgRoot | Sort-Object Name | ForEach-Object {
        if ($_.PSIsContainer) { "  {0}/" -f $_.Name }
        else { "  {0}  ({1:N0} B)" -f $_.Name, $_.Length }
    }
    Write-Host ""
    Write-Host ("文件数: {0}  目录数: {1}" -f $files.Count, $dirs.Count)
    Write-Host ("ZIP : {0}" -f $file.FullName)
    Write-Host ("大小: {0:N2} MB ({1:N0} B)" -f ($file.Length / 1MB), $file.Length)
    Write-Host ("SHA256: {0}" -f $hash)
}
finally {
    Pop-Location
    if (Test-Path -LiteralPath $tmp) { Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue }
}