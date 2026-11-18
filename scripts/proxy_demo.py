#!/usr/bin/env python3
"""PROXY protocol v1 本地演示客户端。

在 TLS 握手前向 8443 端口发送一行明文 PROXY v1 头，再完成 TLS 握手并
请求 /whoami，打印服务端的归属判定结果。

前置条件（管理面把本机加入可信网段）：

    curl -X PUT http://127.0.0.1:8000/proxy/rules \
      -H 'Content-Type: application/json' \
      -d '{"networks": ["127.0.0.0/8"]}'

用法：

    python scripts/proxy_demo.py                          # TCP4 头，伪造客户端 203.0.113.7
    python scripts/proxy_demo.py --client-ip 198.51.100.9 --client-port 46000
    python scripts/proxy_demo.py --proto TCP6 --client-ip 2001:db8::7 --server-ip 2001:db8::1
    python scripts/proxy_demo.py --no-proxy-header        # 不发头（可信网段下会被拒绝）
"""

from __future__ import annotations

import argparse
import json
import socket
import ssl
import sys


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--host", default="127.0.0.1", help="TLS 服务地址（默认 127.0.0.1）")
    parser.add_argument("--port", type=int, default=8443, help="TLS 服务端口（默认 8443）")
    parser.add_argument("--proto", choices=["TCP4", "TCP6"], default="TCP4", help="代理头协议标记")
    parser.add_argument("--client-ip", default="203.0.113.7", help="头中声明的实际客户端地址")
    parser.add_argument("--client-port", type=int, default=40000, help="头中声明的客户端端口")
    parser.add_argument("--server-ip", default="127.0.0.1", help="头中声明的目的地址")
    parser.add_argument("--server-port", type=int, default=8443, help="头中声明的目的端口")
    parser.add_argument(
        "--no-proxy-header",
        action="store_true",
        help="不发送代理头（演示直连；若本机已属可信网段，服务端将拒绝）",
    )
    args = parser.parse_args()

    raw = socket.create_connection((args.host, args.port), timeout=10)
    peer = raw.getsockname()
    try:
        if args.no_proxy_header:
            print(f"[demo] 直连 {args.host}:{args.port}，不发送代理头")
        else:
            line = (
                f"PROXY {args.proto} {args.client_ip} {args.server_ip} "
                f"{args.client_port} {args.server_port}\r\n"
            )
            print(f"[demo] 本地端口 {peer[1]}，先发送代理头: {line.strip()}")
            raw.sendall(line.encode("ascii"))

        ctx = ssl._create_unverified_context()
        try:
            tls = ctx.wrap_socket(raw, server_hostname="api.local")
        except Exception as exc:
            print(f"[demo] TLS 握手失败（连接可能已被拒绝）: {exc}")
            return 1
        with tls:
            tls.sendall(
                b"GET /whoami HTTP/1.1\r\nHost: api.local\r\nConnection: close\r\n\r\n"
            )
            chunks = []
            while True:
                chunk = tls.recv(4096)
                if not chunk:
                    break
                chunks.append(chunk)
        response = b"".join(chunks)
        body = response.split(b"\r\n\r\n", 1)[1]
        print("[demo] /whoami 响应:")
        print(json.dumps(json.loads(body.decode()), ensure_ascii=False, indent=2))
        return 0
    finally:
        raw.close()


if __name__ == "__main__":
    sys.exit(main())
