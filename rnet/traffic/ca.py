"""MITM 代理的证书签发层（自签根 CA + 按 host 叶子证书）。

对应 ARTEX 内置 go-mitmproxy 的证书能力：worker 被注入
``HTTPS_PROXY`` 与本 CA 后，代理才能解密 TLS。本模块只做证书/密钥，不碰
socket 与 HTTP —— 代理服务器由 ``traffic/proxy.py`` 组合使用。

设计要点：

- **根 CA 幂等**：``<ca_dir>/mitmproxy-ca-cert.pem`` 与
  ``<ca_dir>/mitmproxy-ca-key.pem`` 同时存在时直接加载，不重新生成；
  任一缺失才生成一对新的（并发加载/生成有进程内目录锁）。
- **叶子证书缓存**：``<ca_dir>/certs/<sanitized_host>.pem`` + ``.key``；
  同 host 多线程只签发一次（进程内 per-host 锁），写文件用临时文件 + 原子
  ``os.replace``，不会读到半个证书。
- **SAN**：域名用 ``DNSName``，IP（v4/v6）用 ``IPAddress``；host 先做
  IDNA/小写/去端口/去尾点规范化，含路径分隔符、NUL、空标签等非法 host
  直接 ``ValueError``，绝不会写出 ``certs/`` 目录。
- **签名算法**：RSA-2048 + SHA-256；根 CA 10 年，叶子 30 天。

接口（其他模块按此调用）::

    ca = CertificateAuthority.load_or_create(ca_dir)
    ca.cert_path                     # 根 CA PEM 路径（给 SSL_CERT_FILE / cafile）
    cert_path, key_path = ca.cert_for_host(host)
    ctx.load_cert_chain(cert_path, key_path)
"""

from __future__ import annotations

import hashlib
import ipaddress
import os
import re
import tempfile
import threading
from datetime import datetime, timedelta, timezone
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

#: 根 CA 文件名（与 ARTEX 的 go-mitmproxy 布局对齐）。
CA_CERT_NAME = "mitmproxy-ca-cert.pem"
CA_KEY_NAME = "mitmproxy-ca-key.pem"

#: 叶子证书目录名。
CERTS_DIRNAME = "certs"

#: 根 CA 有效期（天）。
CA_VALIDITY_DAYS = 3650
#: 叶子证书有效期（天）。
LEAF_VALIDITY_DAYS = 30
#: RSA 位长。
RSA_KEY_SIZE = 2048

#: 叶子证书 Subject 里的组织名。
_ORG_NAME = "RNET"

#: 允许出现在规范化 host 里的字符（IDNA 之后只会有这些；下划线容忍内部主机名）。
_HOST_ALLOWED = re.compile(r"^[a-z0-9._-]+$")

#: 进程内目录锁：同一 ca_dir 的 load_or_create 串行化。
_DIR_LOCKS: dict[str, threading.RLock] = {}
#: 进程内 host 锁：(ca_dir, 规范化 host) → 锁。
_HOST_LOCKS: dict[tuple[str, str], threading.Lock] = {}
_LOCKS_GUARD = threading.Lock()


def _dir_lock(path: str) -> threading.RLock:
    with _LOCKS_GUARD:
        lock = _DIR_LOCKS.get(path)
        if lock is None:
            lock = threading.RLock()
            _DIR_LOCKS[path] = lock
        return lock


def _host_lock(ca_dir: str, host: str) -> threading.Lock:
    key = (ca_dir, host)
    with _LOCKS_GUARD:
        lock = _HOST_LOCKS.get(key)
        if lock is None:
            lock = threading.Lock()
            _HOST_LOCKS[key] = lock
        return lock


def _atomic_write(path: str, data: bytes, *, mode: int = 0o644) -> None:
    """写临时文件后 ``os.replace``，避免并发读到半截内容。"""
    directory = os.path.dirname(path)
    os.makedirs(directory, exist_ok=True)
    fd, tmp_path = tempfile.mkstemp(prefix=".tmp-", dir=directory)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        try:
            os.chmod(tmp_path, mode)
        except OSError:
            pass
        os.replace(tmp_path, path)
    finally:
        try:
            os.unlink(tmp_path)
        except FileNotFoundError:
            pass


def _pem_cert(cert: x509.Certificate) -> bytes:
    return cert.public_bytes(serialization.Encoding.PEM)


def _pem_key(key: Any) -> bytes:
    return key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )


def _load_cert(path: str) -> x509.Certificate:
    with open(path, "rb") as handle:
        return x509.load_pem_x509_certificate(handle.read())


def _load_key(path: str) -> Any:
    with open(path, "rb") as handle:
        return serialization.load_pem_private_key(handle.read(), password=None)


def _normalize_host(host: str) -> str:
    """把 CONNECT 的 host 规范成可签 SAN / 可做缓存 key 的字符串。

    支持 ``example.com:443`` / ``[::1]:8443`` / 大写 / 尾点；拒绝空值、路径
    分隔符、NUL、非法域名标签（例如 ``..``）。IP 返回压缩后的标准文本。
    """
    raw = str(host or "").strip()
    if not raw:
        raise ValueError("host 不能为空")
    if "\x00" in raw or "/" in raw or "\\" in raw:
        raise ValueError(f"非法 host: {host!r}")

    value = raw
    if value.startswith("["):
        end = value.find("]")
        if end < 0:
            raise ValueError(f"非法 host: {host!r}")
        value = value[1:end]
    elif value.count(":") == 1:
        # domain / IPv4:port；裸 IPv6 会有多个冒号，不能按端口切。
        head, _, port = value.rpartition(":")
        if head and port.isdigit():
            value = head
    value = value.strip().strip(".").lower()
    if not value:
        raise ValueError(f"非法 host: {host!r}")

    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        pass

    try:
        ascii_host = value.encode("idna").decode("ascii").lower().strip(".")
    except UnicodeError as exc:
        raise ValueError(f"非法 host: {host!r}") from exc
    if not ascii_host or ascii_host == ".." or ".." in ascii_host.split("."):
        raise ValueError(f"非法 host: {host!r}")
    labels = ascii_host.split(".")
    if any(not label or len(label) > 63 for label in labels):
        raise ValueError(f"非法 host: {host!r}")
    if not _HOST_ALLOWED.fullmatch(ascii_host):
        raise ValueError(f"非法 host: {host!r}")
    return ascii_host


def _sanitize_filename(host: str) -> str:
    """host → 安全文件名；只允许字母数字/点/下划线/连字符。"""
    name = re.sub(r"[^A-Za-z0-9._-]", "_", host).strip(".")
    if not name:
        name = "host"
    if len(name) > 120:
        name = name[:80] + "-" + hashlib.sha256(host.encode("utf-8")).hexdigest()[:16]
    return name


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def _make_san(host: str) -> x509.SubjectAlternativeName:
    if _is_ip(host):
        return x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address(host))])
    return x509.SubjectAlternativeName([x509.DNSName(host)])


def _matches_host(cert: x509.Certificate, host: str) -> bool:
    """缓存命中前做一次轻校：SAN 对得上、且未过期。"""
    try:
        try:
            san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        except x509.ExtensionNotFound:
            return False
        if _is_ip(host):
            values = san.get_values_for_type(x509.IPAddress)
            if not any(str(value) == host for value in values):
                return False
        else:
            values = san.get_values_for_type(x509.DNSName)
            if host not in {str(value).lower() for value in values}:
                return False
        now = datetime.now(timezone.utc)
        return cert.not_valid_before_utc <= now <= cert.not_valid_after_utc
    except Exception:  # noqa: BLE001 - 缓存损坏就重新签
        return False


def _build_ca(now: datetime) -> tuple[Any, x509.Certificate]:
    key = rsa.generate_private_key(public_exponent=65537, key_size=RSA_KEY_SIZE)
    subject = x509.Name(
        [
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, _ORG_NAME),
            x509.NameAttribute(NameOID.COMMON_NAME, "RNET CA"),
        ]
    )
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=1))
        .not_valid_after(now + timedelta(days=CA_VALIDITY_DAYS))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(key.public_key()),
            critical=False,
        )
        .sign(key, hashes.SHA256())
    )
    return key, cert


def _build_leaf(
    host: str, ca_cert: x509.Certificate, ca_key: Any, now: datetime
) -> tuple[Any, x509.Certificate]:
    key = rsa.generate_private_key(public_exponent=65537, key_size=RSA_KEY_SIZE)
    subject = x509.Name(
        [
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, _ORG_NAME),
            x509.NameAttribute(NameOID.COMMON_NAME, host[:64]),
        ]
    )
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(ca_cert.subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=1))
        .not_valid_after(now + timedelta(days=LEAF_VALIDITY_DAYS))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=True,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]),
            critical=False,
        )
        .add_extension(_make_san(host), critical=False)
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(key.public_key()),
            critical=False,
        )
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()),
            critical=False,
        )
    )
    return key, builder.sign(ca_key, hashes.SHA256())


class CertificateAuthority:
    """自签根 CA + 按 host 签发的叶子证书（线程安全、磁盘缓存）。"""

    def __init__(
        self,
        ca_dir: str,
        ca_cert: x509.Certificate,
        ca_key: Any,
        cert_path: str,
        key_path: str,
    ) -> None:
        self._ca_dir = ca_dir
        self._ca_cert = ca_cert
        self._ca_key = ca_key
        self._cert_path = cert_path
        self._key_path = key_path
        self._certs_dir = os.path.join(ca_dir, CERTS_DIRNAME)
        os.makedirs(self._certs_dir, exist_ok=True)

    # ---------------------------------------------------------------- 根 CA
    @classmethod
    def load_or_create(cls, ca_dir: str) -> "CertificateAuthority":
        """加载（不存在则生成）根 CA。同一目录并发调用只生成一次。"""
        directory = os.path.abspath(os.fspath(ca_dir))
        os.makedirs(directory, exist_ok=True)
        cert_path = os.path.join(directory, CA_CERT_NAME)
        key_path = os.path.join(directory, CA_KEY_NAME)
        with _dir_lock(directory):
            cert_exists = os.path.isfile(cert_path)
            key_exists = os.path.isfile(key_path)
            if cert_exists and key_exists:
                try:
                    ca_cert = _load_cert(cert_path)
                    ca_key = _load_key(key_path)
                    cert_pub = ca_cert.public_key().public_bytes(
                        serialization.Encoding.PEM,
                        serialization.PublicFormat.SubjectPublicKeyInfo,
                    )
                    key_pub = ca_key.public_key().public_bytes(
                        serialization.Encoding.PEM,
                        serialization.PublicFormat.SubjectPublicKeyInfo,
                    )
                    if cert_pub != key_pub:
                        raise ValueError("根 CA 证书与私钥不匹配")
                except Exception as exc:  # noqa: BLE001
                    raise ValueError(
                        f"根 CA 损坏: {cert_path} / {key_path}: {exc}"
                    ) from exc
            else:
                now = datetime.now(timezone.utc)
                ca_key, ca_cert = _build_ca(now)
                _atomic_write(cert_path, _pem_cert(ca_cert), mode=0o644)
                _atomic_write(key_path, _pem_key(ca_key), mode=0o600)
        return cls(directory, ca_cert, ca_key, cert_path, key_path)

    @property
    def cert_path(self) -> str:
        """根 CA 证书 PEM 路径（worker 的 SSL_CERT_FILE / 客户端 cafile）。"""
        return self._cert_path

    @property
    def key_path(self) -> str:
        """根 CA 私钥 PEM 路径（不要外发；代理内部使用）。"""
        return self._key_path

    def ca_fingerprint(self) -> str:
        """根 CA 的 SHA-256 指纹（冒号分隔大写十六进制），供 UI 展示。"""
        digest = self._ca_cert.fingerprint(hashes.SHA256())
        return ":".join(f"{byte:02X}" for byte in digest)

    def ca_cert_pem(self) -> bytes:
        """根 CA 的 PEM 字节（便携访问；大多数调用方用 cert_path）。"""
        return _pem_cert(self._ca_cert)

    # ---------------------------------------------------------------- 叶子证书
    def _leaf_paths(self, host: str) -> tuple[str, str]:
        base = os.path.join(self._certs_dir, _sanitize_filename(host))
        return base + ".pem", base + ".key"

    def _issue_leaf(self, host: str) -> tuple[Any, x509.Certificate]:
        """真正签发（调用方已持有 per-host 锁）。"""
        return _build_leaf(
            host, self._ca_cert, self._ca_key, datetime.now(timezone.utc)
        )

    def cert_for_host(self, host: str) -> tuple[str, str]:
        """返回 ``(叶子证书 PEM 路径, 私钥 PEM 路径)``；同 host 只签发一次。"""
        canonical = _normalize_host(host)
        cert_path, key_path = self._leaf_paths(canonical)
        with _host_lock(self._ca_dir, canonical):
            if os.path.isfile(cert_path) and os.path.isfile(key_path):
                try:
                    cached = _load_cert(cert_path)
                    if _matches_host(cached, canonical):
                        return cert_path, key_path
                except Exception:  # noqa: BLE001 - 缓存坏/被删就重签
                    pass
            key, cert = self._issue_leaf(canonical)
            _atomic_write(cert_path, _pem_cert(cert), mode=0o644)
            _atomic_write(key_path, _pem_key(key), mode=0o600)
        return cert_path, key_path


__all__ = [
    "CA_CERT_NAME",
    "CA_KEY_NAME",
    "CA_VALIDITY_DAYS",
    "CERTS_DIRNAME",
    "CertificateAuthority",
    "LEAF_VALIDITY_DAYS",
    "RSA_KEY_SIZE",
]