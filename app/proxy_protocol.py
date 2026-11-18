"""PROXY protocol v1（明文头）解析与连接级读取。

仅支持 v1 文本格式（HAProxy 规范）::

    PROXY TCP4 203.0.113.7 10.0.0.1 40000 8443\\r\\n
    PROXY TCP6 2001:db8::1 2001:db8::2 40000 8443\\r\\n
    PROXY UNKNOWN\\r\\n

设计要点：
* 判定“是否代理头”用 MSG_PEEK 窥视，不消费任何字节——直连 TLS 客户端的
  ClientHello 一个字节都不会被误吞；
* 读取全程带超时（防慢头攻击占住连接线程），且只在每连接线程里执行，
  不阻塞 accept 主循环；
* 行格式严格按规范校验：单空格分隔、CRLF 结尾、全长 <= 107 字节、
  地址族与 TCP4/TCP6 标记一致、端口 0-65535。
"""

from __future__ import annotations

import dataclasses
import ipaddress
import socket
import time

PROXY_PREFIX = b"PROXY "
# v1 规范：含 CRLF 在内最长 107 字节（TCP6 最坏情况）
MAX_PROXY_LINE = 107


class ProxyHeaderError(ValueError):
    """代理头缺失、损坏或不被允许（连接应被拒绝）。"""


@dataclasses.dataclass(frozen=True)
class ProxyInfo:
    """一条合法 PROXY v1 头的解析结果。protocol 为 UNKNOWN 时地址字段为 None。"""

    protocol: str  # "TCP4" | "TCP6" | "UNKNOWN"
    src_ip: str | None
    src_port: int | None
    dst_ip: str | None
    dst_port: int | None

    def to_dict(self) -> dict:
        return dataclasses.asdict(self)


# --------------------------------------------------------------------------- #
# 行解析（纯函数，便于单测）
# --------------------------------------------------------------------------- #

def parse_proxy_line(line: bytes) -> ProxyInfo:
    """解析一条完整的 PROXY v1 行（含结尾 CRLF）。不合法抛 ProxyHeaderError。"""
    if not isinstance(line, (bytes, bytearray)):
        raise ProxyHeaderError("代理头必须是字节流")
    line = bytes(line)
    if len(line) > MAX_PROXY_LINE:
        raise ProxyHeaderError(f"代理头超过 {MAX_PROXY_LINE} 字节上限")
    if not line.endswith(b"\r\n"):
        raise ProxyHeaderError("代理头缺少 CRLF 结尾")
    try:
        text = line[:-2].decode("ascii")
    except UnicodeDecodeError as exc:
        raise ProxyHeaderError("代理头含非 ASCII 字节") from exc

    parts = text.split(" ")  # 规范为单空格；多空格会产生空字段从而判损坏
    if len(parts) < 2 or parts[0] != "PROXY":
        raise ProxyHeaderError("缺少 PROXY 前缀")
    proto = parts[1]

    if proto == "UNKNOWN":
        # 规范允许：代理自身不知道对端地址；接收方按 TCP 对端归属
        if len(parts) != 2:
            raise ProxyHeaderError("UNKNOWN 头不应携带地址字段")
        return ProxyInfo("UNKNOWN", None, None, None, None)

    if proto not in ("TCP4", "TCP6"):
        raise ProxyHeaderError(f"不支持的协议标记 {proto!r}（仅支持 TCP4/TCP6/UNKNOWN）")
    if len(parts) != 6:
        raise ProxyHeaderError("地址头字段数量不正确（应为 6 段）")

    src_ip, dst_ip, src_port, dst_port = parts[2], parts[3], parts[4], parts[5]
    try:
        src = ipaddress.ip_address(src_ip)
        dst = ipaddress.ip_address(dst_ip)
    except ValueError as exc:
        raise ProxyHeaderError(f"代理头 IP 地址非法: {exc}") from exc
    want = ipaddress.IPv4Address if proto == "TCP4" else ipaddress.IPv6Address
    if not isinstance(src, want) or not isinstance(dst, want):
        raise ProxyHeaderError(f"{proto} 头携带了错误地址族的地址")

    try:
        sp = int(src_port, 10)
        dp = int(dst_port, 10)
    except ValueError as exc:
        raise ProxyHeaderError("代理头端口不是数字") from exc
    if not (0 <= sp <= 65535 and 0 <= dp <= 65535):
        raise ProxyHeaderError("代理头端口越界（0-65535）")

    return ProxyInfo(proto, str(src), sp, str(dst), dp)


# --------------------------------------------------------------------------- #
# 连接级读取（带超时；在每连接线程中调用）
# --------------------------------------------------------------------------- #

def _remaining(deadline: float, what: str) -> float:
    left = deadline - time.monotonic()
    if left <= 0:
        raise ProxyHeaderError(f"{what}超时")
    return left


def await_proxy_prefix(sock: socket.socket, timeout: float) -> bool:
    """窥视连接起始字节，判断是否为 PROXY v1 头。不消费任何字节。

    返回 True  = 起始为 "PROXY "（代理头）；
    返回 False = 起始字节已不可能是代理头（直连流量，如 TLS ClientHello）。
    对端迟迟不发数据或在头未完整前关闭 → ProxyHeaderError。
    """
    deadline = time.monotonic() + timeout
    while True:
        sock.settimeout(_remaining(deadline, "等待对端首字节"))
        try:
            chunk = sock.recv(len(PROXY_PREFIX), socket.MSG_PEEK)
        except socket.timeout as exc:
            raise ProxyHeaderError("等待对端首字节超时") from exc
        if not chunk:
            raise ProxyHeaderError("对端在发送任何数据前关闭了连接")
        if len(chunk) == len(PROXY_PREFIX):
            return chunk == PROXY_PREFIX
        # 不足 6 字节：若仍是 "PROXY " 的前缀（如被拆分的 b"PRO"），继续等
        if PROXY_PREFIX.startswith(chunk):
            continue
        return False


def consume_proxy_line(sock: socket.socket, timeout: float) -> bytes:
    """从连接上读取并消费一条完整代理头行（含 CRLF），返回原始字节。

    调用方已通过 await_proxy_prefix 确认这是代理头，因此可以真正读走字节；
    逐字节读取保证头之后的 TLS 字节原样留在内核缓冲区。
    行过长、出现孤立 CR/LF、对端中途关闭或超时 → ProxyHeaderError。
    """
    deadline = time.monotonic() + timeout
    buf = bytearray()
    while True:
        sock.settimeout(_remaining(deadline, "等待完整代理头"))
        try:
            byte = sock.recv(1)
        except socket.timeout as exc:
            raise ProxyHeaderError("代理头不完整，等待超时") from exc
        if not byte:
            raise ProxyHeaderError("对端在代理头中途关闭了连接")
        buf += byte
        if len(buf) > MAX_PROXY_LINE:
            raise ProxyHeaderError(f"代理头超过 {MAX_PROXY_LINE} 字节上限")
        if byte == b"\n":
            if len(buf) < 2 or buf[-2] != 0x0D:  # \n 前必须是 \r
                raise ProxyHeaderError("代理头换行损坏（缺少 CR）")
            return bytes(buf)
        if len(buf) >= 2 and buf[-2] == 0x0D and byte != b"\r":
            # \r 之后只允许紧跟 \n
            raise ProxyHeaderError("代理头含孤立 CR")


def read_proxy_header(sock: socket.socket, timeout: float) -> ProxyInfo:
    """读取并解析一条完整 PROXY v1 头（调用方已确认前缀存在）。"""
    return parse_proxy_line(consume_proxy_line(sock, timeout))
