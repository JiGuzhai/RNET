"""证据正文的内容寻址存储。

## 与 traffic 的 blob 存储有什么不同

两者都是内容寻址(sha256 命名),但**用途相反**:

| | traffic blob | evidence blob |
| --- | --- | --- |
| 生命周期 | 可丢弃,GC 回收 | **长期保存**,证明用 |
| GC 策略 | 无引用即删 | 一天的宽限期 |
| 校验 | 写入时算一次 | **读取时也校验** |

证据是"这条漏洞确实存在"的凭据。它必须能对抗:
磁盘位翻转、外部篡改、不完整的拷贝。

## `hash_path` 的三重校验

```python
if len(hash) != 64:                     # 长度
if 非十六进制:                            # 字符集
if hash != hash.lower():                # 必须小写
```

第三条最容易漏 —— 大小写混用会让同一个 blob 落到不同路径,
而且 `hash[:2]` 也可能撞到别的桶。

这与 traffic 的 `BLOB_HASH_RE` 是同样的防御,但这里**必须更严**:
证据路径会出现在导出包里,跨机器传递。

## `write_body` 的写入顺序

```
1. 建 .staging 目录(0700)
2. 临时文件里写 + 同时算 sha256
3. 校验长度与(可选的)预期哈希
4. fsync 文件
5. 若目标已存在 → 校验它,成功则只 touch 时间(刷新宽限期)
6. 否则 mkdir + rename(原子)
7. fsync 目录(让 rename 持久化)
```

第 5 步是我觉得最巧妙的一点:已存在的文件**不覆盖**,而是校验后返回。
理由:

> A new body becomes visible only after a durable write. Failed SQL commits
> may leave unreferenced files; GC reaps those after a full day's grace period.

也就是说——如果上次写入成功但 SQL 事务回滚了,文件会留在盘上(成为孤儿)。
这次再写同样的内容时,复用它是安全的(内容寻址保证字节相同),
而且「touch 一下」能**刷新它的宽限期**,避免刚被引用就被 GC 掉。"""

from __future__ import annotations

import hashlib
import os
import shutil
from dataclasses import dataclass
from typing import BinaryIO, Any

#: 证据哈希的长度(sha256 hex)。
HASH_HEX_LENGTH = 64

#: 暂存目录名。
STAGING_DIR_NAME = ".staging"

#: blob 子目录名。
BLOB_DIR_NAME = "blobs"

#: 文件/目录权限。
DIR_MODE = 0o700
FILE_MODE = 0o600


class EvidenceError(RuntimeError):
    """证据存储的错误。"""


def hash_path(base_dir: str, digest: str) -> str:
    """算出证据正文的路径。对应 ``hashPath``。

    布局:``<base>/blobs/<前2位>/<hash>.bin``

    校验三条:

    1. 长度必须是 64
    2. 必须是十六进制
    3. 必须是小写

    第 3 条不能省 —— 大小写混用会让同一份内容落到不同路径,
    而且 ``digest[:2]`` 可能撞到别的桶。

    异常 ``EvidenceError``。
    """
    text = str(digest or "")
    if len(text) != HASH_HEX_LENGTH:
        raise EvidenceError("invalid evidence hash")
    if text != text.lower():
        raise EvidenceError("invalid evidence hash")
    try:
        int(text, 16)
    except ValueError as exc:
        raise EvidenceError("invalid evidence hash") from exc
    return os.path.join(base_dir, BLOB_DIR_NAME, text[:2], f"{text}.bin")


def verify_file(path: str, digest: str, length: int) -> None:
    """校验一个证据文件:长度与 sha256。对应 ``verifyFile``。

    异常 ``EvidenceError``(校验失败)/ ``OSError``(读不到)。
    """
    hasher = hashlib.sha256()
    size = 0
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            hasher.update(chunk)
            size += len(chunk)
    if size != length or hasher.hexdigest() != digest:
        raise EvidenceError(f"证据正文校验失败: {digest}")


@dataclass(slots=True)
class WriteResult:
    """``write_body`` 的结果。"""

    digest: str = ""
    #: 是否复用了已存在的文件(未写入新字节)。
    reused: bool = False


class EvidenceStore:
    """证据正文存储。对应 Go 的 ``Store``(只含存储部分)。

    完整版还要接 ``db.DB`` 做绑定表操作。本类只负责**写正文**,
    让它可以独立测试。
    """

    def __init__(self, base_dir: str) -> None:
        self.base_dir = base_dir

    @property
    def staging_dir(self) -> str:
        return os.path.join(self.base_dir, STAGING_DIR_NAME)

    def write_body(
        self,
        source: BinaryIO | bytes,
        expected_length: int = -1,
        expected_hash: str = "",
    ) -> WriteResult:
        """写入一份证据正文。对应 ``writeBody``。

        ``expected_length`` 为负表示不校验长度。

        返回 ``WriteResult``。异常 ``EvidenceError`` / ``OSError``。
        """
        staging = self.staging_dir
        os.makedirs(staging, mode=DIR_MODE, exist_ok=True)

        # 临时文件落在暂存区:写坏了也只污染暂存区
        import tempfile

        handle, temp_path = tempfile.mkstemp(prefix="body-", dir=staging)
        hasher = hashlib.sha256()
        size = 0
        try:
            with os.fdopen(handle, "wb") as sink:
                if isinstance(source, (bytes, bytearray, memoryview)):
                    data = bytes(source)
                    sink.write(data)
                    hasher.update(data)
                    size = len(data)
                else:
                    read = getattr(source, "read", None)
                    if not callable(read):
                        raise EvidenceError("source must be bytes or a file-like object")
                    while True:
                        chunk = read(1 << 20)
                        if not chunk:
                            break
                        sink.write(chunk)
                        hasher.update(chunk)
                        size += len(chunk)
                sink.flush()
                os.fsync(sink.fileno())

            digest = hasher.hexdigest()

            if expected_length >= 0 and size != expected_length:
                raise EvidenceError(
                    f"正文不完整: 预期 {expected_length} 字节，读取 {size} 字节"
                )
            if expected_hash and expected_hash != digest:
                raise EvidenceError("原始流量正文哈希不匹配")

            target = hash_path(self.base_dir, digest)

            # 已存在 → 不覆盖,只校验 + 刷新时间
            if os.path.exists(target):
                verify_file(target, digest, size)
                # 刷新宽限期:被恢复但尚未提交的正文不该马上被 GC
                os.utime(target, None)
                return WriteResult(digest=digest, reused=True)

            os.makedirs(os.path.dirname(target), mode=DIR_MODE, exist_ok=True)
            # rename 是同文件系统内的原子操作
            shutil.move(temp_path, target)
            temp_path = ""   # 已移走,finally 不该再删

            # fsync 目录,让 rename 持久化
            try:
                directory_fd = os.open(os.path.dirname(target), os.O_RDONLY)
            except OSError:
                directory_fd = -1
            if directory_fd >= 0:
                try:
                    os.fsync(directory_fd)
                except OSError:
                    pass
                finally:
                    os.close(directory_fd)

            return WriteResult(digest=digest, reused=False)
        finally:
            if temp_path:
                try:
                    os.remove(temp_path)
                except OSError:
                    pass

    def open_body(self, digest: str) -> tuple[Any, int]:
        """打开一个证据正文供读取。对应 ``OpenBody``(存储部分)。

        返回 ``(文件对象, 大小)``。调用方负责关闭。

        异常 ``EvidenceError``(哈希非法)/ ``FileNotFoundError``。
        """
        path = hash_path(self.base_dir, digest)
        handle = open(path, "rb")  # noqa: SIM115 - 调用方负责关闭
        return handle, os.path.getsize(path)

    def body_size(self, digest: str) -> int:
        """正文大小。异常 ``FileNotFoundError``。"""
        return os.path.getsize(hash_path(self.base_dir, digest))


__all__ = [
    "BLOB_DIR_NAME",
    "DIR_MODE",
    "EvidenceError",
    "EvidenceStore",
    "FILE_MODE",
    "HASH_HEX_LENGTH",
    "STAGING_DIR_NAME",
    "WriteResult",
    "hash_path",
    "verify_file",
]