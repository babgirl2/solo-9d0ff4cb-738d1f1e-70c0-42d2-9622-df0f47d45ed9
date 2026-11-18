"""面向 api.local 的 HTTPS 演示服务（含 PROXY protocol v1 支持）。

关键能力：
* 使用标准库 ssl.SSLContext，从 CertificateStore 的现役版本文件加载证书；
* 后台线程轮询 current.json 与 proxy_rules.json，发现新版本即原子替换
  内存对象；已建立的连接仍持有旧 context/旧规则快照，会把在途请求处理完；
* PROXY protocol v1：可信代理网段内的对端必须在 TLS 握手前发送
  `PROXY TCP4/TCP6 ...` 明文头，/whoami 按头中地址归属实际客户端；
  直连连接按 TCP 对端归属；非可信来源伪造代理头、可信代理缺头或
  头损坏一律拒绝连接；
* 代理头等待与 TLS 握手都在每连接线程里进行（带超时），
  慢头/慢握手不会阻塞 accept 主循环和其他连接；
* /slow 端点模拟耗时请求，用于验证换证不中断在途请求；
* 证书或规则重载失败时保留上一个可用版本，服务不中断。
"""

from __future__ import annotations

import dataclasses
import http.server
import json
import os
import socket
import ssl
import threading
import time
from pathlib import Path

from .cert_store import CertificateStore
from .proxy_protocol import (
    ProxyHeaderError,
    await_proxy_prefix,
    read_proxy_header,
)
from .proxy_rules import DEFAULT_RULES, ProxyRulesStore, TrustedProxyRules

POLL_INTERVAL = float(os.environ.get("CERT_POLL_INTERVAL", "0.5"))
# 等待 PROXY 头的上限（秒）：可信代理必须在此时间内发完整头
PROXY_HEADER_TIMEOUT = float(os.environ.get("PROXY_HEADER_TIMEOUT", "5"))


class RotatingSSLContext:
    """持有当前 SSLContext，按 current.json 版本号热切换。"""

    def __init__(self, store: CertificateStore):
        self._store = store
        self._lock = threading.Lock()
        self._context: ssl.SSLContext | None = None
        self._loaded_version: int | None = None
        self.reload(initial=True)

    @property
    def loaded_version(self) -> int | None:
        return self._loaded_version

    def get(self) -> ssl.SSLContext:
        with self._lock:
            assert self._context is not None
            return self._context

    def reload(self, initial: bool = False) -> bool:
        """检查现役版本是否变化并重新加载。返回是否发生了切换。"""
        try:
            version = self._store._read_current_version()
            if version is None:
                return False
            if not initial and version == self._loaded_version:
                return False
            cert_path, key_path = self._store.current_paths()
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            # 显式给出最小版本，避免演示环境与系统默认值差异
            ctx.minimum_version = ssl.TLSVersion.TLSv1_2
            ctx.load_cert_chain(certfile=str(cert_path), keyfile=str(key_path))
            with self._lock:
                old = self._context
                self._context = ctx
                self._loaded_version = version
            # 旧 context 不主动关闭：正在处理的连接仍在使用它，
            # 等连接结束后由 GC/OpenSSL 自行释放。
            del old
            return True
        except (ssl.SSLError, OSError, FileNotFoundError, json.JSONDecodeError, KeyError) as exc:
            # 落盘已是原子操作，这里主要防御外部误删；保留旧 context 继续服务
            print(f"[tls] 证书重载失败，保留版本 {self._loaded_version}: {exc!r}", flush=True)
            return False


class RotatingProxyRules:
    """持有当前可信代理规则快照，按 proxy_rules.json 版本号热切换。

    加载失败（文件损坏/被误删）时保留内存中最后一份完整规则。
    """

    def __init__(self, store: ProxyRulesStore):
        self._store = store
        self._lock = threading.Lock()
        self._rules: TrustedProxyRules = DEFAULT_RULES
        self.reload(initial=True)

    def get(self) -> TrustedProxyRules:
        with self._lock:
            return self._rules

    def reload(self, initial: bool = False) -> bool:
        try:
            rules = self._store.read()
        except Exception as exc:  # 文件损坏等：沿用最后完整规则
            print(
                f"[tls] 代理规则重载失败，保留版本 v{self._rules.version}: {exc!r}",
                flush=True,
            )
            return False
        if not initial and rules.version == self._rules.version:
            return False
        with self._lock:
            self._rules = rules
        return True


@dataclasses.dataclass(frozen=True)
class ConnIdentity:
    """一条连接的归属判定结果（接入时按当时规则快照确定，全程不变）。"""

    peer_ip: str
    peer_port: int
    client_ip: str
    client_port: int
    via_proxy: bool
    proxy_protocol: str | None
    proxy_header: dict | None
    rules_version: int

    def to_dict(self) -> dict:
        return {
            "peer": {"ip": self.peer_ip, "port": self.peer_port},
            "client": {"ip": self.client_ip, "port": self.client_port},
            "via_proxy": self.via_proxy,
            "proxy_protocol": self.proxy_protocol,
            "proxy_header": self.proxy_header,
            "rules_version": self.rules_version,
        }


class DemoHandler(http.server.BaseHTTPRequestHandler):
    server_version = "CertRotateDemo/1.1"
    # 所有响应都带 Content-Length，可安全启用 HTTP/1.1（keep-alive），
    # 用于验证“一条连接全程只按接入时的规则快照归属”。
    protocol_version = "HTTP/1.1"

    def _json(self, code: int, payload: dict) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _identity(self) -> ConnIdentity:
        ident = getattr(self.server._conn_local, "identity", None)
        if ident is None:  # 兜底：按直连归属
            host, port = self.client_address[0], self.client_address[1]
            ident = ConnIdentity(
                peer_ip=host,
                peer_port=port,
                client_ip=host,
                client_port=port,
                via_proxy=False,
                proxy_protocol=None,
                proxy_header=None,
                rules_version=self.server._rotating_rules.get().version,
            )
        return ident

    def do_GET(self) -> None:  # noqa: N802 - stdlib 命名
        if self.path in ("/", "/health"):
            self._json(200, {"status": "ok", "service": "https-demo"})
        elif self.path == "/whoami":
            # 连接对端（peer）与实际客户端（client）归属
            self._json(200, {"status": "ok", **self._identity().to_dict()})
        elif self.path.startswith("/slow"):
            # ?seconds=3，默认 3 秒，上限 30 秒
            from urllib.parse import parse_qs, urlparse

            qs = parse_qs(urlparse(self.path).query)
            try:
                seconds = min(max(float(qs.get("seconds", ["3"])[0]), 0), 30)
            except ValueError:
                seconds = 3
            time.sleep(seconds)
            self._json(200, {"status": "ok", "slept_seconds": seconds})
        else:
            self._json(404, {"detail": "not found"})

    def log_message(self, fmt: str, *args) -> None:  # 安静一点
        print(f"[tls] {self.address_string()} {fmt % args}", flush=True)


def _close_quietly(sock) -> None:
    try:
        sock.close()
    except OSError:
        pass


def _close_rejected(sock, drain_timeout: float = 1.0) -> None:
    """拒绝连接时优雅关闭（lingering close）。

    直接 close 一个接收缓冲区还有未读数据的连接会让内核发 RST，
    对端只能看到 “connection reset”；先半关发送方向并短暂排空对端
    数据，对端就能读到干净的 EOF。排空有超时与上限，且在每连接线程
    中执行，不会阻塞其他连接。
    """
    try:
        sock.shutdown(socket.SHUT_WR)
    except OSError:
        pass
    try:
        sock.settimeout(drain_timeout)
        deadline = time.monotonic() + drain_timeout
        while time.monotonic() < deadline:
            if not sock.recv(4096):
                break
    except (OSError, socket.timeout):
        pass
    _close_quietly(sock)


class ThreadingHTTPServerTLS(http.server.ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(
        self,
        addr,
        handler,
        rotating_ctx: RotatingSSLContext,
        rotating_rules: RotatingProxyRules,
        header_timeout: float = PROXY_HEADER_TIMEOUT,
    ):
        super().__init__(addr, handler)
        self._rotating_ctx = rotating_ctx
        self._rotating_rules = rotating_rules
        self._header_timeout = header_timeout
        self._conn_local = threading.local()

    def get_request(self):
        # accept 主循环只负责接入，绝不在此等待对端发数据：
        # 代理头读取与 TLS 握手都推迟到每连接线程，慢头不阻塞其他连接。
        return self.socket.accept()

    def _establish_identity(self, sock, peer_ip: str, peer_port: int, rules: TrustedProxyRules) -> ConnIdentity:
        """按当前规则快照完成代理头处理，返回连接归属。失败抛 ProxyHeaderError。"""
        trusted = rules.is_trusted(peer_ip)
        has_header = await_proxy_prefix(sock, self._header_timeout)
        if has_header and not trusted:
            raise ProxyHeaderError("非可信来源伪造 PROXY 代理头")
        if trusted and not has_header:
            raise ProxyHeaderError("可信代理未按约定发送 PROXY 头")
        if not has_header:
            # 直连：按 TCP 对端归属
            return ConnIdentity(
                peer_ip=peer_ip,
                peer_port=peer_port,
                client_ip=peer_ip,
                client_port=peer_port,
                via_proxy=False,
                proxy_protocol=None,
                proxy_header=None,
                rules_version=rules.version,
            )
        info = read_proxy_header(sock, self._header_timeout)
        if info.protocol == "UNKNOWN":
            # 规范语义：代理不知道客户端地址，按 TCP 对端（即代理自身）归属
            return ConnIdentity(
                peer_ip=peer_ip,
                peer_port=peer_port,
                client_ip=peer_ip,
                client_port=peer_port,
                via_proxy=True,
                proxy_protocol="UNKNOWN",
                proxy_header=info.to_dict(),
                rules_version=rules.version,
            )
        return ConnIdentity(
            peer_ip=peer_ip,
            peer_port=peer_port,
            client_ip=info.src_ip,
            client_port=info.src_port,
            via_proxy=True,
            proxy_protocol=info.protocol,
            proxy_header=info.to_dict(),
            rules_version=rules.version,
        )

    def process_request_thread(self, request, client_address):
        peer_ip, peer_port = client_address[0], client_address[1]
        # 每条连接接入时抓取一版规则快照，整条连接只按它归属
        rules = self._rotating_rules.get()
        try:
            identity = self._establish_identity(request, peer_ip, peer_port, rules)
        except ProxyHeaderError as exc:
            print(
                f"[tls] 拒绝连接 {peer_ip}:{peer_port}（规则 v{rules.version}）: {exc}",
                flush=True,
            )
            _close_rejected(request)
            return
        except OSError as exc:
            print(f"[tls] 连接 {peer_ip}:{peer_port} 读取失败: {exc!r}", flush=True)
            _close_quietly(request)
            return

        # 恢复阻塞模式后在本线程完成 TLS 握手；握手时取当前最新证书 context，
        # 之后证书热切换不影响本条连接。
        request.settimeout(None)
        try:
            tls_sock = self._rotating_ctx.get().wrap_socket(request, server_side=True)
        except Exception as exc:
            print(f"[tls] TLS 握手失败 {peer_ip}:{peer_port}: {exc!r}", flush=True)
            _close_quietly(request)
            return

        self._conn_local.identity = identity
        # client_address 传“实际客户端”，访问日志直接可见真实来源
        super().process_request_thread(
            tls_sock, (identity.client_ip, identity.client_port)
        )


def _watch_loop(rotating_ctx: RotatingSSLContext, rotating_rules: RotatingProxyRules) -> None:
    while True:
        time.sleep(POLL_INTERVAL)
        try:
            if rotating_ctx.reload():
                print(f"[tls] 已热切换到证书版本 {rotating_ctx.loaded_version}", flush=True)
            if rotating_rules.reload():
                rules = rotating_rules.get()
                print(
                    f"[tls] 已热切换代理规则 v{rules.version}"
                    f"（可信网段 {len(rules.networks)} 条）",
                    flush=True,
                )
        except Exception as exc:  # 守护线程绝不能死
            print(f"[tls] 轮询异常（已忽略）: {exc!r}", flush=True)


def serve(data_dir: str, host: str = "0.0.0.0", port: int = 8443) -> None:
    store = CertificateStore(data_dir)
    store.cleanup_temp()
    store.bootstrap()
    rotating_ctx = RotatingSSLContext(store)

    rules_store = ProxyRulesStore(data_dir)
    rotating_rules = RotatingProxyRules(rules_store)

    watcher = threading.Thread(
        target=_watch_loop, args=(rotating_ctx, rotating_rules), name="hot-reload", daemon=True
    )
    watcher.start()

    server = ThreadingHTTPServerTLS(
        (host, port), DemoHandler, rotating_ctx, rotating_rules, PROXY_HEADER_TIMEOUT
    )
    rules = rotating_rules.get()
    print(
        f"[tls] HTTPS 演示服务监听 {host}:{port}，"
        f"现役证书版本 v{rotating_ctx.loaded_version}，"
        f"代理规则 v{rules.version}（可信网段 {len(rules.networks)} 条），"
        f"代理头超时 {PROXY_HEADER_TIMEOUT}s",
        flush=True,
    )
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.shutdown()
        server.server_close()


if __name__ == "__main__":
    serve(
        data_dir=os.environ.get("CERT_DATA_DIR", "/data/certs"),
        host=os.environ.get("TLS_HOST", "0.0.0.0"),
        port=int(os.environ.get("TLS_PORT", "8443")),
    )
