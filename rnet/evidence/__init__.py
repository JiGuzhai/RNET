"""证据存储:长期保存"这条漏洞确实存在"的凭据。

已完成内容寻址存储(``storage``):严格校验 + 原子写入。``Store`` 的组合
方法(导出 / 绑定 / GC)尚未移植;它们依赖的 db 接口已全部实现,剩余工作
是 evidence 包自身的组合逻辑。"""

from .storage import (
    BLOB_DIR_NAME,
    DIR_MODE,
    EvidenceError,
    EvidenceStore,
    FILE_MODE,
    HASH_HEX_LENGTH,
    STAGING_DIR_NAME,
    WriteResult,
    hash_path,
    verify_file,
)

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