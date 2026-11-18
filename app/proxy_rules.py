"""可信代理网段规则：内存表示与本地文件持久化。

存储布局（与证书共用 DATA_DIR）::

    proxy_rules.json        {"version": N, "networks": [...CIDR...], "updated_at": ...}
    .proxy_rules.lock       跨进程互斥锁（fcntl.flock）

设计要点（与 cert_store 对齐）：
* 写入先落临时文件并 fsync，再 os.replace 原子替换；任何一步失败，
  磁盘上仍是最后一份完整规则，重启后沿用它；
* 更新采用整表替换 + 版本号递增，可选 expected_version 做 CAS，
  防止两个值班员交错覆盖；
* 读取方（TLS 服务）轮询文件，加载失败保留内存中最后一份完整规则；
* 默认（文件不存在）不信任任何网段：所有连接按直连归属，
  任何 PROXY 头都视为伪造并拒绝。
"""

from __future__ import annotations

import dataclasses
import datetime as _dt
import fcntl
import ipaddress
import json
import os
from pathlib import Path

MAX_NETWORKS = 256
MAX_CIDR_LEN = 64


class ProxyRulesError(ValueError):
    """规则内容非法或规则文件损坏。"""


class RulesVersionConflictError(Exception):
    """expected_version 与现役规则版本不一致（CAS 冲突）。"""

    def __init__(self, message: str, current_version: int | None):
        super().__init__(message)
        self.current_version = current_version


@dataclasses.dataclass(frozen=True)
class TrustedProxyRules:
    """一版不可变规则快照。每条连接在接入时抓取一份，全程只按它归属。"""

    version: int
    networks: tuple  # tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...]
    updated_at: str | None
    source: str  # "file" | "default"

    def is_trusted(self, ip_str: str) -> bool:
        try:
            ip = ipaddress.ip_address(ip_str)
        except ValueError:
            return False
        return any(ip in net for net in self.networks)

    def to_dict(self) -> dict:
        return {
            "version": self.version,
            "networks": [str(n) for n in self.networks],
            "updated_at": self.updated_at,
            "source": self.source,
        }


#: 缺省规则：不信任任何代理（安全缺省）
DEFAULT_RULES = TrustedProxyRules(version=0, networks=(), updated_at=None, source="default")


def normalize_networks(networks) -> tuple:
    """校验并规范化 CIDR 列表，返回去重后的 ip_network 元组。非法抛 ProxyRulesError。"""
    if not isinstance(networks, (list, tuple)):
        raise ProxyRulesError("networks 必须是 CIDR 字符串列表")
    if len(networks) > MAX_NETWORKS:
        raise ProxyRulesError(f"网段数量超过 {MAX_NETWORKS} 条上限")
    normalized: list = []
    seen: set = set()
    for entry in networks:
        if not isinstance(entry, str) or not entry.strip():
            raise ProxyRulesError(f"网段条目必须是非空字符串: {entry!r}")
        entry = entry.strip()
        if len(entry) > MAX_CIDR_LEN:
            raise ProxyRulesError(f"网段条目过长: {entry!r}")
        try:
            net = ipaddress.ip_network(entry, strict=False)
        except ValueError as exc:
            raise ProxyRulesError(f"非法 CIDR 网段 {entry!r}: {exc}") from exc
        if net not in seen:
            seen.add(net)
            normalized.append(net)
    return tuple(normalized)


class ProxyRulesStore:
    """规则文件的读写与原子替换。多进程安全（flock）。"""

    def __init__(self, data_dir: str | os.PathLike = "/data/certs"):
        self.data_dir = Path(data_dir)
        self.rules_file = self.data_dir / "proxy_rules.json"
        self.lock_file = self.data_dir / ".proxy_rules.lock"
        self.data_dir.mkdir(parents=True, exist_ok=True)

    # ---------------- 基础工具 ---------------- #

    @staticmethod
    def _fsync_dir(path: Path) -> None:
        fd = os.open(str(path), os.O_RDONLY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)

    def _lock(self):
        fh = open(self.lock_file, "a+")
        fcntl.flock(fh.fileno(), fcntl.LOCK_EX)
        return fh

    # ---------------- 读 ---------------- #

    def read(self) -> TrustedProxyRules:
        """读取磁盘规则。文件不存在 → 缺省空规则；文件损坏 → ProxyRulesError。"""
        try:
            raw = self.rules_file.read_text(encoding="utf-8")
        except FileNotFoundError:
            return DEFAULT_RULES
        try:
            data = json.loads(raw)
            version = int(data["version"])
            networks = normalize_networks(data["networks"])
            updated_at = data.get("updated_at")
        except (json.JSONDecodeError, KeyError, TypeError, ValueError) as exc:
            raise ProxyRulesError(f"规则文件损坏，拒绝采用: {exc}") from exc
        return TrustedProxyRules(
            version=version, networks=networks, updated_at=updated_at, source="file"
        )

    # ---------------- 写 ---------------- #

    def _write_atomic(self, version: int, networks: tuple, updated_at: str) -> None:
        payload = {
            "version": version,
            "networks": [str(n) for n in networks],
            "updated_at": updated_at,
        }
        tmp = self.data_dir / "proxy_rules.json.new"
        tmp.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
        with open(tmp, "rb") as fh:
            os.fsync(fh.fileno())
        os.replace(tmp, self.rules_file)
        self._fsync_dir(self.data_dir)

    def update(
        self,
        networks,
        expected_version: int | None = None,
    ) -> tuple[TrustedProxyRules, bool]:
        """整表替换可信网段。返回 (新规则, 是否实际变更)。

        校验在锁外完成；CAS 复核与落盘在锁内完成。任何写入失败都不会
        触碰磁盘上的现役规则文件。
        """
        normalized = normalize_networks(networks)
        lock = self._lock()
        try:
            current = self.read()
            if expected_version is not None and expected_version != current.version:
                raise RulesVersionConflictError(
                    f"expected_version={expected_version}，现役规则版本已为 {current.version}",
                    current_version=current.version,
                )
            if normalized == current.networks and current.source == "file":
                return current, False
            new_version = current.version + 1
            updated_at = _dt.datetime.now(_dt.timezone.utc).isoformat()
            self._write_atomic(new_version, normalized, updated_at)
            return (
                TrustedProxyRules(
                    version=new_version,
                    networks=normalized,
                    updated_at=updated_at,
                    source="file",
                ),
                True,
            )
        finally:
            lock.close()
