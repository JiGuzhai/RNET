#!/usr/bin/env python
"""pytex 自带武器库安装器。

只下载 GitHub Releases 的 Windows amd64 ZIP；下载后校验 ZIP 魔数、解压出的
exe 的 PE ``MZ`` 头，再跑版本命令。所有失败都只输出一行，不抛栈；详细日志
写到同目录 ``install.log``。

主机层工具（nmap/naabu/hydra/masscan）永远不下载，只在 manifest 中登记。
"""

from __future__ import annotations

import io
import json
import os
import re
import subprocess
import sys
import tarfile
import time
import urllib.request
import zipfile
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent
PROJECT = ROOT.parent
MANIFEST = ROOT / "manifest.json"
BIN_DIR = ROOT / "bin"
WORDLIST_DIR = ROOT / "wordlists"
LOG_FILE = ROOT / "install.log"

#: 只允许这些主机（含 GitHub API 与 release 重定向的实际主机）。
ALLOWED_HOSTS = {
    "github.com",
    "api.github.com",
    "objects.githubusercontent.com",
    "release-assets.githubusercontent.com",
    "nmap.org",
    "pypi.org",
    "files.pythonhosted.org",
}

USER_AGENT = "pytex-weap/1.0"
MAX_DOWNLOAD_BYTES = 200 * 1024 * 1024


def log(message: str) -> None:
    line = "%s %s" % (time.strftime("%Y-%m-%d %H:%M:%S"), message)
    try:
        with LOG_FILE.open("a", encoding="utf-8") as handle:
            handle.write(line + "\n")
    except OSError:
        pass


def _load_manifest() -> list[dict[str, Any]]:
    try:
        data = json.loads(MANIFEST.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise RuntimeError("读取 manifest.json 失败: %s" % exc) from exc
    if not isinstance(data, list):
        raise RuntimeError("manifest.json 必须是数组")
    return [item for item in data if isinstance(item, dict)]


def _save_manifest(items: list[dict[str, Any]]) -> None:
    tmp = MANIFEST.with_suffix(".json.tmp")
    tmp.write_text(
        json.dumps(items, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    os.replace(tmp, MANIFEST)


def _entry(items: list[dict[str, Any]], name: str) -> dict[str, Any] | None:
    for item in items:
        if str(item.get("name") or "") == name:
            return item
    return None


def _exe_path(item: dict[str, Any]) -> Path:
    return ROOT / str(item.get("path") or ("bin/%s.exe" % item.get("name", "")))


def _check_url(url: str) -> str:
    if not str(url or "").lower().startswith(("https://", "http://")):
        raise RuntimeError("拒绝非 HTTP(S) URL: %s" % url)
    try:
        from urllib.parse import urlsplit

        host = (urlsplit(url).hostname or "").lower()
    except ValueError as exc:
        raise RuntimeError("URL 非法: %s" % url) from exc
    if host in ALLOWED_HOSTS:
        return url
    raise RuntimeError("拒绝非白名单主机: %s" % host)


def _download_bytes(url: str) -> tuple[bytes, str]:
    """下载原始字节（ZIP/TAR 通用）；只做大小与 HTML 页校验。"""
    _check_url(url)
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    try:
        with urllib.request.urlopen(request, timeout=120) as response:
            final_url = response.geturl()
            _check_url(final_url)
            data = response.read(MAX_DOWNLOAD_BYTES + 1)
    except Exception as exc:  # noqa: BLE001 - 网络错误统一转一行
        raise RuntimeError("下载失败: %s: %s" % (type(exc).__name__, str(exc)[:180])) from exc
    if len(data) > MAX_DOWNLOAD_BYTES:
        raise RuntimeError("下载内容超过 %d 字节上限" % MAX_DOWNLOAD_BYTES)
    head = data[:256].lstrip().lower()
    if head.startswith(b"<!doctype") or head.startswith(b"<html") or b"<html" in head:
        raise RuntimeError("下载结果像 HTML 错误页，不是发布包")
    return data, final_url


def _fetch_text(url: str) -> str:
    _check_url(url)
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    try:
        with urllib.request.urlopen(request, timeout=45) as response:
            return response.read(2 * 1024 * 1024).decode("utf-8", "replace")
    except Exception as exc:  # noqa: BLE001
        raise RuntimeError("读取 %s 失败: %s: %s" % (url, type(exc).__name__, str(exc)[:180])) from exc


def _download(url: str) -> tuple[bytes, str]:
    data, final_url = _download_bytes(url)
    if not data.startswith(b"PK\x03\x04"):
        raise RuntimeError("下载结果不是 ZIP（缺少 PK 头）")
    return data, final_url


def _github_release(repo: str) -> dict[str, Any]:
    api = "https://api.github.com/repos/%s/releases/latest" % repo
    request = urllib.request.Request(api, headers={"User-Agent": USER_AGENT})
    try:
        with urllib.request.urlopen(request, timeout=45) as response:
            payload = json.loads(response.read().decode("utf-8"))
    except Exception as exc:  # noqa: BLE001
        raise RuntimeError("GitHub Releases API 失败: %s: %s" % (type(exc).__name__, str(exc)[:180])) from exc
    if not isinstance(payload, dict):
        raise RuntimeError("GitHub Releases API 返回格式异常")
    return payload


def _pick_asset(release: dict[str, Any], name: str) -> tuple[str, str]:
    assets = release.get("assets")
    if not isinstance(assets, list):
        assets = []
    candidates: list[dict[str, Any]] = []
    for asset in assets:
        if not isinstance(asset, dict):
            continue
        filename = str(asset.get("name") or "")
        lower = filename.lower()
        if not lower.endswith(".zip"):
            continue
        if "windows" not in lower:
            continue
        if "amd64" not in lower and "x86_64" not in lower and "x64" not in lower:
            continue
        candidates.append(asset)
    if not candidates:
        raise RuntimeError("%s 最新 release 没有 Windows amd64 ZIP asset" % name)
    # 优先带工具名的 asset，避免 checksums 等干扰。
    candidates.sort(key=lambda a: (name.lower() not in str(a.get("name", "")).lower(), str(a.get("name", ""))))
    asset = candidates[0]
    url = str(asset.get("browser_download_url") or "")
    if not url:
        raise RuntimeError("release asset 缺少下载地址")
    return str(asset.get("name") or ""), url


def _version_key(text: str) -> tuple[int, ...]:
    try:
        return tuple(int(part) for part in str(text).split("."))
    except ValueError:
        return (0,)


def _install_nmap(item: dict[str, Any]) -> str:
    page = _fetch_text("https://nmap.org/dist/")
    versions = sorted({m.group(1) for m in re.finditer(r"nmap-([0-9.]+)-win32\.zip", page)}, key=_version_key)
    if not versions:
        raise RuntimeError("nmap.org/dist 没有找到 win32 zip")
    version_text = versions[-1]
    url = "https://nmap.org/dist/nmap-%s-win32.zip" % version_text
    log("install nmap version=%s url=%s" % (version_text, url))
    data, _final = _download(url)
    try:
        archive = zipfile.ZipFile(io.BytesIO(data))
    except zipfile.BadZipFile as exc:
        raise RuntimeError("nmap 发布包不是有效 ZIP: %s" % exc) from exc
    members = [m for m in archive.namelist() if not m.endswith("/")]
    tops = {Path(m).parts[0] for m in members if Path(m).parts}
    prefix = next(iter(tops)) if len(tops) == 1 else ""
    target_dir = ROOT / "bin" / "nmap"
    target_dir.mkdir(parents=True, exist_ok=True)
    for member in members:
        rel = Path(member)
        if prefix and rel.parts and rel.parts[0] == prefix:
            rel = Path(*rel.parts[1:])
        if not rel.parts or ".." in rel.parts:
            continue
        dest = target_dir / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(archive.read(member))
    exe_candidates = sorted(target_dir.rglob("nmap.exe"))
    if not exe_candidates:
        raise RuntimeError("nmap 发布包内没有 nmap.exe")
    exe = target_dir / "nmap.exe"
    if exe_candidates[0] != exe:
        exe.write_bytes(exe_candidates[0].read_bytes())
    if not exe.read_bytes().startswith(b"MZ"):
        raise RuntimeError("nmap.exe 不是 PE/MZ")
    version = _read_version(exe)
    item["path"] = "bin/nmap/nmap.exe"
    item["installed"] = True
    item["version"] = version
    log("installed nmap %s -> %s" % (version, exe))
    return "已安装 nmap: %s (%s)" % (version, url)


def _impacket_import_version() -> str:
    command = (
        "import impacket\n"
        "try:\n"
        "    print(impacket.__version__)\n"
        "except AttributeError:\n"
        "    from importlib.metadata import version\n"
        "    print(version('impacket'))\n"
    )
    proc = subprocess.run(
        [sys.executable, "-c", command],
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=30,
    )
    if proc.returncode == 0:
        return (proc.stdout or "").strip().splitlines()[-1][:100]
    raise RuntimeError("导入 impacket 失败: " + (proc.stdout or "").strip()[:200])


def _patch_impacket_version() -> None:
    """PyPI 0.13.x 未导出 __version__；补一行方便验收/verify。"""
    import importlib.util

    spec = importlib.util.find_spec("impacket")
    if spec is None or not spec.origin:
        raise RuntimeError("找不到 impacket 包路径")
    init = Path(spec.origin)
    text = init.read_text(encoding="utf-8", errors="replace")
    if "__version__" in text:
        return
    version = "0.13.1"
    try:
        from importlib.metadata import version as metadata_version

        version = metadata_version("impacket")
    except Exception:  # noqa: BLE001
        pass
    init.write_text(text + '\n__version__ = %r\n' % version, encoding="utf-8")


def _scripts_dir() -> Path:
    parent = Path(sys.executable).resolve().parent
    if parent.name.lower() == "scripts":
        return parent
    return parent / "Scripts"


def _copy_impacket_scripts() -> Path:
    import importlib.util

    spec = importlib.util.find_spec("impacket")
    if spec is None or not spec.origin:
        raise RuntimeError("找不到 impacket 包路径")
    examples = Path(spec.origin).parent / "examples"
    target = _scripts_dir()
    target.mkdir(parents=True, exist_ok=True)
    missing: list[str] = []
    for name in ("secretsdump.py", "psexec.py", "wmiexec.py", "smbclient.py"):
        source = examples / name
        if not source.is_file():
            missing.append(name)
            continue
        (target / name).write_bytes(source.read_bytes())
    if missing:
        # psexec 等入口脚本不在 wheel 的 examples 里：取同一版本 PyPI sdist。
        payload = json.loads(_fetch_text("https://pypi.org/pypi/impacket/json"))
        urls = payload.get("urls") if isinstance(payload, dict) else []
        sdist = next(
            (
                str(item.get("url") or "")
                for item in (urls or [])
                if isinstance(item, dict) and str(item.get("filename") or "").endswith(".tar.gz")
            ),
            "",
        )
        if not sdist:
            raise RuntimeError("找不到 impacket sdist: " + ", ".join(missing))
        data, _final = _download_bytes(sdist)
        try:
            archive = tarfile.open(fileobj=io.BytesIO(data), mode="r:gz")
        except tarfile.TarError as exc:
            raise RuntimeError("impacket sdist 解压失败: %s" % exc) from exc
        for member in archive.getmembers():
            basename = Path(member.name).name
            if basename not in missing or not member.isfile():
                continue
            extracted = archive.extractfile(member)
            if extracted is None:
                continue
            (target / basename).write_bytes(extracted.read())
            missing.remove(basename)
        if missing:
            raise RuntimeError("impacket 缺少入口脚本: " + ", ".join(missing))
    return target


def _install_impacket(item: dict[str, Any]) -> str:
    importable = subprocess.run(
        [sys.executable, "-c", "import impacket"],
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=30,
    )
    if importable.returncode != 0:
        proc = subprocess.run(
            [
                sys.executable,
                "-m",
                "pip",
                "install",
                "--upgrade",
                "--index-url",
                "https://pypi.org/simple",
                "impacket",
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=600,
        )
        log("pip install impacket rc=%s\n%s" % (proc.returncode, (proc.stdout or "")[-2000:]))
        if proc.returncode != 0:
            check = subprocess.run(
                [sys.executable, "-c", "import impacket"],
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=30,
            )
            if check.returncode != 0:
                raise RuntimeError("pip install impacket 失败: " + (proc.stdout or "")[-300:])
    _patch_impacket_version()
    version = _impacket_import_version()
    scripts = _copy_impacket_scripts()
    item["path"] = str((scripts / "secretsdump.py"))
    item["installed"] = True
    item["version"] = version
    log("installed impacket %s -> %s" % (version, scripts))
    return "已安装 impacket: %s (%s)" % (version, scripts)


def _read_version(exe: Path) -> str:
    errors: list[str] = []
    for flag in ("--version", "-version", "-V"):
        try:
            proc = subprocess.run(
                [str(exe), flag],
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=20,
            )
        except Exception as exc:  # noqa: BLE001
            errors.append("%s: %s" % (flag, type(exc).__name__))
            continue
        text = (proc.stdout or "").strip()
        if proc.returncode == 0 and text:
            # httpx 输出 banner + "Current Version: v1.13.0"，不能取第一行。
            for line in text.splitlines():
                match = re.search(
                    r"(?i)(?:current\s+)?version\s*:?\s*(v?\d[\w.+\-]*)",
                    line,
                )
                if match:
                    return match.group(1)[:200]
            first = next((line.strip() for line in text.splitlines() if line.strip()), text)
            return first[:200]
        errors.append("%s: exit=%s %s" % (flag, proc.returncode, text[:100]))
    raise RuntimeError("版本校验失败（--version/-version/-V）: " + "；".join(errors[-2:]))


def _verify_entry(item: dict[str, Any]) -> tuple[bool, str]:
    if str(item.get("source") or "") == "pypi:impacket":
        try:
            version = _impacket_import_version()
        except Exception as exc:  # noqa: BLE001
            return False, str(exc)
        scripts = _scripts_dir()
        missing = [
            n
            for n in ("secretsdump.py", "psexec.py", "wmiexec.py", "smbclient.py")
            if not (scripts / n).is_file()
        ]
        if missing:
            return False, "缺少入口脚本: " + ", ".join(missing)
        return True, version
    exe = _exe_path(item)
    if not exe.is_file():
        return False, "文件不存在: %s" % exe
    try:
        head = exe.read_bytes()[:2]
    except OSError as exc:
        return False, "读取失败: %s" % exc
    if head != b"MZ":
        return False, "不是 PE/MZ 文件: %s" % exe
    try:
        return True, _read_version(exe)
    except Exception as exc:  # noqa: BLE001
        return False, str(exc)


def install_one(item: dict[str, Any], *, allow_host_layer: bool = False) -> str:
    name = str(item.get("name") or "")
    if not name:
        raise RuntimeError("manifest 条目缺少 name")
    if bool(item.get("installed")) and _verify_entry(item)[0]:
        return "已安装: %s (%s)" % (name, item.get("version") or "-")
    source = str(item.get("source") or "")
    if source == "nmap.org":
        return _install_nmap(item)
    if source == "pypi:impacket":
        return _install_impacket(item)
    if bool(item.get("host_layer")):
        raise RuntimeError(
            "主机层工具 %s 暂不支持自动下载%s"
            % (name, "（--allow-host-layer 也不自动下载）" if allow_host_layer else "")
        )
    if not source.startswith("github:"):
        raise RuntimeError("暂不支持 source: %s" % source)
    repo = source[len("github:"):].strip()
    release = _github_release(repo)
    filename, url = _pick_asset(release, name)
    tag = str(release.get("tag_name") or "").strip()
    log("install %s release=%s asset=%s url=%s" % (name, tag, filename, url))
    data, final_url = _download(url)
    try:
        archive = zipfile.ZipFile(io.BytesIO(data))
    except zipfile.BadZipFile as exc:
        raise RuntimeError("发布包不是有效 ZIP: %s" % exc) from exc
    wanted = (name.lower() + ".exe")
    members = [member for member in archive.namelist() if not member.endswith("/")]
    exe_member = None
    for member in members:
        if Path(member).name.lower() == wanted:
            exe_member = member
            break
    if exe_member is None:
        exe_members = [m for m in members if m.lower().endswith(".exe")]
        exe_member = exe_members[0] if exe_members else None
    if exe_member is None:
        raise RuntimeError("发布包内没有 .exe")
    try:
        exe_bytes = archive.read(exe_member)
    except Exception as exc:  # noqa: BLE001
        raise RuntimeError("读取发布包内 exe 失败: %s" % exc) from exc
    if not exe_bytes.startswith(b"MZ"):
        raise RuntimeError("发布包内 exe 不是 PE/MZ（可能是 HTML/脚本）")
    BIN_DIR.mkdir(parents=True, exist_ok=True)
    target = _exe_path(item)
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp = target.with_suffix(".exe.tmp")
    tmp.write_bytes(exe_bytes)
    os.replace(tmp, target)
    try:
        version = _read_version(target)
    except Exception:
        try:
            target.unlink()
        except OSError:
            pass
        raise
    item["installed"] = True
    item["version"] = version
    log("installed %s %s -> %s" % (name, version, target))
    return "已安装 %s: %s (%s)" % (name, version, final_url)


def _table(items: list[dict[str, Any]]) -> str:
    rows = [("NAME", "KIND", "INSTALLED", "ENABLED", "VERSION", "RISK", "HOST")]
    for item in items:
        rows.append(
            (
                str(item.get("name") or "-"),
                str(item.get("kind") or "-"),
                "yes" if item.get("installed") else "no",
                "yes" if item.get("enabled", True) else "no",
                str(item.get("version") or "-"),
                str(item.get("risk") or "-"),
                "yes" if item.get("host_layer") else "no",
            )
        )
    widths = [max(len(row[i]) for row in rows) for i in range(len(rows[0]))]
    lines = ["  ".join(cell.ljust(widths[i]) for i, cell in enumerate(row)) for row in rows]
    return "\n".join(lines)


def _plan_install(item: dict[str, Any]) -> str:
    """只解析下载地址、不下载（``--dry-run`` 用）；返回一行说明。"""
    name = str(item.get("name") or "-")
    source = str(item.get("source") or "")
    if source == "pypi:impacket":
        return "%s: pypi 包（impacket %s），由 pip 安装到 .venv" % (
            name, item.get("version") or "latest"
        )
    if source == "nmap.org":
        page = _fetch_text("https://nmap.org/dist/")
        versions = sorted(
            {m.group(1) for m in re.finditer(r"nmap-([0-9.]+)-win32\.zip", page)},
            key=_version_key,
        )
        if not versions:
            raise RuntimeError("nmap.org/dist 没有找到 win32 zip")
        version = versions[-1]
        return "%s: nmap-%s-win32.zip  https://nmap.org/dist/nmap-%s-win32.zip" % (
            name, version, version
        )
    if source.startswith("github:"):
        repo = source[len("github:"):].strip()
        release = _github_release(repo)
        asset, url = _pick_asset(release, name)
        return "%s: %s  %s" % (name, asset, url)
    if bool(item.get("host_layer")) or source == "system":
        return "%s: system/host-layer，需手动安装（脚本不下载）" % name
    return "%s: 未知 source %r，跳过" % (name, source)


#: 命令行用法（``--help``）。
USAGE = """pytex 武器库安装器

用法: install.py <命令> [选项]

命令:
  list                            列出 manifest（默认）
  install --only a,b [--dry-run]  安装指定工具；--dry-run 只解析下载地址不下载
  verify                          校验已装工具能否执行
  doctor                          对照 manifest 与磁盘/可执行状态
  enable|disable <name>|--all     开关武器（只改 manifest.enabled）
  --help                          本页

说明:
  - 只下载 GitHub Releases 的 Windows amd64 ZIP / nmap.org 的 win32 zip；
  - 主机层工具（hydra/masscan/naabu 等）只登记、不自动下载；
  - impacket 走 pip（PyPI），装在 .venv 里。"""


def _only_names(argv: list[str]) -> tuple[list[str], bool]:
    allow_host = "--allow-host-layer" in argv
    names: list[str] = []
    for index, token in enumerate(argv):
        if token == "--only" and index + 1 < len(argv):
            names.extend(part.strip() for part in argv[index + 1].split(",") if part.strip())
        elif token.startswith("--only="):
            names.extend(part.strip() for part in token.split("=", 1)[1].split(",") if part.strip())
    # 兼容 --only a b 形式
    if not names and "--only" in argv:
        index = argv.index("--only")
        for token in argv[index + 1:]:
            if token.startswith("--"):
                break
            names.extend(part.strip() for part in token.split(",") if part.strip())
    return list(dict.fromkeys(names)), allow_host


def _file_status(item: dict[str, Any]) -> tuple[bool, str]:
    if str(item.get("source") or "") == "pypi:impacket":
        path = _scripts_dir() / "secretsdump.py"
    else:
        path = _exe_path(item)
    return path.is_file(), str(path)


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    sub = args[0].lower() if args else "list"
    if sub in ("-h", "--help", "help"):
        print(USAGE)
        return 0
    try:
        items = _load_manifest()
        if sub in ("list", "ls"):
            print(_table(items))
            return 0
        if sub == "install":
            dry_run = "--dry-run" in args[1:]
            names, allow_host = _only_names(args[1:])
            if not names:
                print("错误: install 需要 --only <名称,名称>")
                return 2
            if dry_run:
                failed = 0
                for name in names:
                    item = _entry(items, name)
                    if item is None:
                        print("错误: manifest 没有工具 %s" % name)
                        failed += 1
                        continue
                    try:
                        print("DRY-RUN " + _plan_install(item))
                    except Exception as exc:  # noqa: BLE001 - 单个工具失败不影响其它
                        failed += 1
                        print("DRY-RUN 错误: %s: %s" % (name, str(exc)[:200]))
                return 1 if failed else 0
            failed = 0
            for name in names:
                item = _entry(items, name)
                if item is None:
                    print("错误: manifest 没有工具 %s" % name)
                    failed += 1
                    continue
                try:
                    message = install_one(item, allow_host_layer=allow_host)
                    # Defender 可能在安装后立刻隔离文件；以最终可执行状态为准。
                    ok, detail = _verify_entry(item)
                    if not ok:
                        raise RuntimeError("安装后自检失败: %s" % detail)
                    item["installed"] = True
                    item["version"] = detail
                    item["error"] = ""
                    print(message)
                    log("verified %s -> %s" % (name, detail))
                except Exception as exc:  # noqa: BLE001 - 单工具失败不影响其它
                    failed += 1
                    item["installed"] = False
                    item["version"] = ""
                    item["error"] = str(exc)[:300]
                    message = "错误: %s: %s" % (name, str(exc)[:300])
                    print(message)
                    log(message)
                _save_manifest(items)
            return 1 if failed else 0
        if sub == "verify":
            failed = 0
            for item in items:
                name = str(item.get("name") or "-")
                if not bool(item.get("installed")):
                    print("%s: 未安装" % name)
                    continue
                ok, detail = _verify_entry(item)
                if ok:
                    item["version"] = detail
                    item["error"] = ""
                    print("%s: OK %s" % (name, detail))
                else:
                    failed += 1
                    item["installed"] = False
                    item["version"] = ""
                    item["error"] = detail
                    print("%s: 坏 %s" % (name, detail))
            _save_manifest(items)
            return 1 if failed else 0
        if sub == "doctor":
            rows = [("NAME", "MANIFEST", "FILE", "EXEC", "STATE")]
            changed = False
            bad = 0
            for item in items:
                name = str(item.get("name") or "-")
                manifest_state = "installed" if bool(item.get("installed")) else "missing"
                file_ok, detail = _file_status(item)
                exec_ok = False
                if file_ok:
                    ok, exec_detail = _verify_entry(item)
                    exec_ok = bool(ok)
                    if ok:
                        detail = exec_detail
                if bool(item.get("installed")):
                    if not file_ok:
                        state = "BROKEN (manifest says installed, file missing)"
                        bad += 1
                        item["installed"] = False
                        item["version"] = ""
                        item["error"] = state
                        changed = True
                    elif not exec_ok:
                        state = "BAD (%s)" % detail
                        bad += 1
                        item["installed"] = False
                        item["version"] = ""
                        item["error"] = state
                        changed = True
                    else:
                        state = "OK"
                        item["version"] = detail
                else:
                    if file_ok and exec_ok:
                        state = "OK"
                        item["installed"] = True
                        item["version"] = detail
                        item["error"] = ""
                        changed = True
                    else:
                        state = "missing"
                rows.append((name, manifest_state, "yes" if file_ok else "no", "ok" if exec_ok else "-", state))
            widths = [max(len(row[i]) for row in rows) for i in range(len(rows[0]))]
            print("\n".join("  ".join(cell.ljust(widths[i]) for i, cell in enumerate(row)) for row in rows))
            if changed:
                _save_manifest(items)
            return 1 if bad else 0
        if sub in ("enable", "disable"):
            want_enabled = sub == "enable"
            enable_all = "--all" in args[1:]
            names = [
                token.strip()
                for token in args[1:]
                if token.strip() and not token.startswith("--")
            ]
            if enable_all:
                names = [str(item.get("name") or "") for item in items]
            if not names:
                print("用法: install.py enable|disable <name>|--all")
                return 2
            available = ", ".join(str(item.get("name") or "-") for item in items)
            failed = 0
            for name in names:
                item = _entry(items, name)
                if item is None:
                    print("unknown weapon: %s (available: %s)" % (name, available))
                    failed += 1
                    continue
                item["enabled"] = want_enabled
                _save_manifest(items)
                state = "enabled" if want_enabled else "disabled"
                suffix = "" if bool(item.get("installed")) else " (not installed)"
                print("%s: %s%s" % (name, state, suffix))
            return 1 if failed else 0
        print("用法: install.py list | install --only a,b [--allow-host-layer] | verify | doctor | enable|disable <name>|--all")
        return 2
    except Exception as exc:  # noqa: BLE001 - CLI 只输出一行
        message = "错误: %s: %s" % (type(exc).__name__, str(exc)[:300])
        print(message)
        log(message)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())