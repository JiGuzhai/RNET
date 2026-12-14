#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""RNET Windows ZIP 打包（Python zipfile 规范实现）。

用法:
    python packaging/windows/build_zip.py [--version 0.1.0] [--repo E:\\RNET\\rnet]

步骤:
    1. git archive --format=zip HEAD → 临时 src.zip（只含 git 跟踪文件）
    2. 用 zipfile 逐条重写：条目名统一 "/"，过滤 .git/.venv/data/__pycache__/weap/bin
    3. 根目录追加 RNET使用手册.docx 与 INSTALL.txt
    4. 输出 dist/RNET-<version>-win64.zip，打印条目数/大小/SHA256
"""

from __future__ import annotations

import argparse
import hashlib
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

HERE = Path(__file__).resolve().parent          # packaging/windows
DEFAULT_ROOT = HERE.parent.parent               # repo root
DEFAULT_DIST = DEFAULT_ROOT.parent / "dist"

SKIP_PARTS = {".git", ".venv", "data", "__pycache__"}
SKIP_NAMES = {"config.json", "install.log", ".DS_Store"}


def clean_name(name: str) -> str:
    return name.replace("\\", "/").lstrip("/")


def skip(name: str) -> bool:
    parts = name.split("/")
    if any(part in SKIP_PARTS for part in parts):
        return True
    if "weap" in parts and "bin" in parts:
        return True
    if parts and parts[-1] in SKIP_NAMES:
        return True
    return False


def build(repo: Path, dist: Path, version: str) -> int:
    repo = repo.resolve()
    dist.mkdir(parents=True, exist_ok=True)
    out = dist / ("RNET-%s-win64.zip" % version)

    with tempfile.TemporaryDirectory(prefix="rnet-zip-") as tmp:
        src = Path(tmp) / "src.zip"
        proc = subprocess.run(
            [\n                "git", "-c", "core.autocrlf=false", "-c", "core.eol=lf",\n                "-C", str(repo), "archive", "--format=zip", "-o", str(src), "HEAD",\n            ],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        if proc.returncode != 0:
            print("git archive 失败: " + (proc.stderr or "").strip(), file=sys.stderr)
            return 1

        entries = 0
        with zipfile.ZipFile(src) as zin, zipfile.ZipFile(
            out, "w", compression=zipfile.ZIP_DEFLATED
        ) as zout:
            for info in zin.infolist():
                name = clean_name(info.filename)
                if not name or info.is_dir() or skip(name):
                    continue
                data = zin.read(info)
                zi = zipfile.ZipInfo(name, date_time=info.date_time)
                zi.compress_type = zipfile.ZIP_DEFLATED
                zi.external_attr = info.external_attr
                zout.writestr(zi, data)
                entries += 1

            extras = [
                (HERE / "RNET使用手册.docx", "RNET使用手册.docx"),
                (repo.parent / "RNET使用手册.docx", "RNET使用手册.docx"),
                (HERE / "INSTALL.txt", "INSTALL.txt"),
            ]
            added: set[str] = set()
            for path, arcname in extras:
                if arcname in added or not path.is_file():
                    continue
                zout.writestr(arcname, path.read_bytes())
                added.add(arcname)
                entries += 1
            if "RNET使用手册.docx" not in added:
                print("警告: 没有找到 RNET使用手册.docx", file=sys.stderr)
            if "INSTALL.txt" not in added:
                print("警告: 没有找到 INSTALL.txt", file=sys.stderr)

    size = out.stat().st_size
    digest = hashlib.sha256(out.read_bytes()).hexdigest()
    print("entries: %d" % entries)
    print("zip    : %s" % out)
    print("size   : %d B (%.2f MB)" % (size, size / 1048576))
    print("sha256 : %s" % digest.upper())
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="build RNET Windows ZIP")
    parser.add_argument("--version", default="0.1.0")
    parser.add_argument("--repo", default=str(DEFAULT_ROOT))
    parser.add_argument("--dist", default=str(DEFAULT_DIST))
    args = parser.parse_args(argv)
    return build(Path(args.repo), Path(args.dist), args.version)


if __name__ == "__main__":
    raise SystemExit(main())