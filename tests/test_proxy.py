"""PROXY v1 解析与可信代理规则存储的单元测试。"""

from __future__ import annotations

import json
import socket
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
# 支持 `python -I`：隔离模式忽略 PYTHONPATH，显式加入外部依赖目录（若存在）
_deps = Path("/tmp/pydeps")
if _deps.is_dir():
    sys.path.insert(0, str(_deps))

from app.proxy_protocol import (  # noqa: E402
    MAX_PROXY_LINE,
    ProxyHeaderError,
    await_proxy_prefix,
    consume_proxy_line,
    parse_proxy_line,
)
from app.proxy_rules import (  # noqa: E402
    DEFAULT_RULES,
    ProxyRulesError,
    ProxyRulesStore,
    RulesVersionConflictError,
    normalize_networks,
)


class ParseProxyLineTests(unittest.TestCase):
    def test_valid_tcp4(self):
        info = parse_proxy_line(b"PROXY TCP4 203.0.113.7 10.0.0.1 40000 8443\r\n")
        self.assertEqual(info.protocol, "TCP4")
        self.assertEqual(info.src_ip, "203.0.113.7")
        self.assertEqual(info.src_port, 40000)
        self.assertEqual(info.dst_ip, "10.0.0.1")
        self.assertEqual(info.dst_port, 8443)

    def test_valid_tcp6(self):
        info = parse_proxy_line(
            b"PROXY TCP6 2001:db8::1 2001:db8::2 443 8443\r\n"
        )
        self.assertEqual(info.protocol, "TCP6")
        self.assertEqual(info.src_ip, "2001:db8::1")
        self.assertEqual(info.dst_ip, "2001:db8::2")

    def test_valid_unknown(self):
        info = parse_proxy_line(b"PROXY UNKNOWN\r\n")
        self.assertEqual(info.protocol, "UNKNOWN")
        self.assertIsNone(info.src_ip)

    def test_reject_malformed(self):
        bad = [
            b"",                                        # 空
            b"PROXY\r\n",                               # 缺协议标记
            b"PROXY TCP4\r\n",                          # 缺地址字段
            b"PROXY TCP4 1.2.3.4 10.0.0.1 40000\r\n",   # 少一段
            b"PROXY TCP4 1.2.3.4 10.0.0.1 1 2 3\r\n",   # 多一段
            b"PROXY TCP9 1.2.3.4 10.0.0.1 1 2\r\n",     # 未知协议
            b"PROXY TCP4 999.1.1.1 10.0.0.1 1 2\r\n",   # 非法 IP
            b"PROXY TCP4 1.2.3.4 10.0.0.1 abc 2\r\n",   # 端口非数字
            b"PROXY TCP4 1.2.3.4 10.0.0.1 65536 2\r\n", # 端口越界
            b"PROXY TCP4 1.2.3.4 10.0.0.1 -1 2\r\n",    # 端口为负
            b"PROXY TCP4 ::1 10.0.0.1 1 2\r\n",         # TCP4 携带 v6 地址
            b"PROXY TCP6 1.2.3.4 10.0.0.1 1 2\r\n",     # TCP6 携带 v4 地址
            b"proxy TCP4 1.2.3.4 10.0.0.1 1 2\r\n",     # 前缀须大写
            b"PROXY  TCP4 1.2.3.4 10.0.0.1 1 2\r\n",    # 双空格
            b"PROXY TCP4 1.2.3.4 10.0.0.1 1 2",         # 缺 CRLF
            b"PROXY TCP4 1.2.3.4 10.0.0.1 1 2\n",       # 只有 LF
            b"PROXY UNKNOWN 1.2.3.4\r\n",               # UNKNOWN 带字段
            b"PROXY TCP4 1.2.3.4 10.0.0.1 1 2\r\n".replace(b"1.2.3.4", "1.2.3.4".encode() + "é".encode()),  # 非 ASCII
        ]
        for line in bad:
            with self.assertRaises(ProxyHeaderError, msg=line):
                parse_proxy_line(line)

    def test_reject_overlong(self):
        line = b"PROXY TCP4 203.0.113.7 10.0.0.1 40000 8443" + b" " * 100 + b"\r\n"
        self.assertGreater(len(line), MAX_PROXY_LINE)
        with self.assertRaises(ProxyHeaderError):
            parse_proxy_line(line)

    def test_max_length_tcp6_accepted(self):
        # 规范最坏情况：全长恰好 <= 107 字节必须接受
        line = (
            b"PROXY TCP6 ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"
            b" ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff 65535 65535\r\n"
        )
        self.assertLessEqual(len(line), MAX_PROXY_LINE)
        info = parse_proxy_line(line)
        self.assertEqual(info.protocol, "TCP6")
        self.assertEqual(info.src_port, 65535)


class SocketReadTests(unittest.TestCase):
    """用 socketpair 验证窥视/消费语义与超时。"""

    def setUp(self):
        self.a, self.b = socket.socketpair()

    def tearDown(self):
        for s in (self.a, self.b):
            try:
                s.close()
            except OSError:
                pass

    def test_direct_traffic_not_consumed(self):
        self.a.sendall(b"\x16\x03\x01\x00\x2e\x01\x00")  # 类 TLS ClientHello 起始
        self.assertFalse(await_proxy_prefix(self.b, timeout=1.0))
        # 直连字节一个都不能少
        self.assertEqual(self.b.recv(7), b"\x16\x03\x01\x00\x2e\x01\x00")

    def test_fragmented_proxy_line(self):
        line = b"PROXY TCP4 203.0.113.7 10.0.0.1 40000 8443\r\n"
        # 逐字节慢速发送，模拟被拆分的代理头
        def drip():
            for i in range(0, len(line), 3):
                self.a.sendall(line[i : i + 3])
                time.sleep(0.01)
            self.a.sendall(b"\x16\x03\x01")  # 头之后的 TLS 起始字节

        t = threading.Thread(target=drip)
        t.start()
        self.assertTrue(await_proxy_prefix(self.b, timeout=5.0))
        got = consume_proxy_line(self.b, timeout=5.0)
        t.join()
        self.assertEqual(got, line)
        # 只消费了代理头，后续字节原样保留
        self.assertEqual(self.b.recv(3), b"\x16\x03\x01")

    def test_timeout_waiting_first_bytes(self):
        start = time.monotonic()
        with self.assertRaises(ProxyHeaderError):
            await_proxy_prefix(self.b, timeout=0.3)
        self.assertLess(time.monotonic() - start, 2.0)

    def test_timeout_mid_header(self):
        self.a.sendall(b"PROXY TCP4 203.0")  # 发一半就停
        with self.assertRaises(ProxyHeaderError):
            consume_proxy_line(self.b, timeout=0.3)

    def test_peer_close_before_and_mid_header(self):
        self.a.close()
        with self.assertRaises(ProxyHeaderError):
            await_proxy_prefix(self.b, timeout=1.0)

        c, d = socket.socketpair()
        c.sendall(b"PROXY TCP4 203.0.113.7")
        c.close()
        with self.assertRaises(ProxyHeaderError):
            consume_proxy_line(d, timeout=1.0)
        d.close()

    def test_bare_lf_and_stray_cr_rejected(self):
        self.a.sendall(b"PROXY TCP4 1.2.3.4 10.0.0.1 1 2\n")
        with self.assertRaises(ProxyHeaderError):
            consume_proxy_line(self.b, timeout=1.0)

    def test_overlong_line_rejected(self):
        self.a.sendall(b"PROXY TCP4 203.0.113.7 10.0.0.1 40000 8443" + b" " * 200)
        with self.assertRaises(ProxyHeaderError):
            consume_proxy_line(self.b, timeout=1.0)


class NormalizeNetworksTests(unittest.TestCase):
    def test_normalize_and_dedupe(self):
        nets = normalize_networks(["10.0.0.0/8", "10.0.0.0/8", "2001:DB8::/32", "192.168.1.7/16"])
        texts = [str(n) for n in nets]
        self.assertEqual(texts, ["10.0.0.0/8", "2001:db8::/32", "192.168.0.0/16"])

    def test_reject_invalid(self):
        for bad in (["not-a-cidr"], ["10.0.0.0/33"], [""], [None], ["10.0.0.0/8", ":::bad"]):
            with self.assertRaises(ProxyRulesError, msg=bad):
                normalize_networks(bad)


class ProxyRulesStoreTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.store = ProxyRulesStore(self.tmp)

    def test_default_when_file_missing(self):
        rules = self.store.read()
        self.assertEqual(rules.version, 0)
        self.assertEqual(rules.networks, ())
        self.assertEqual(rules.source, "default")
        self.assertFalse(rules.is_trusted("127.0.0.1"))

    def test_update_persists_and_versions_advance(self):
        rules, changed = self.store.update(["10.0.0.0/8", "2001:db8::/32"])
        self.assertTrue(changed)
        self.assertEqual(rules.version, 1)
        # 重新打开（模拟重启）读到同一份完整规则
        again = ProxyRulesStore(self.tmp).read()
        self.assertEqual(again.version, 1)
        self.assertEqual([str(n) for n in again.networks], ["10.0.0.0/8", "2001:db8::/32"])
        self.assertEqual(again.source, "file")
        self.assertTrue(again.is_trusted("10.20.30.40"))
        self.assertTrue(again.is_trusted("2001:db8::99"))
        self.assertFalse(again.is_trusted("192.168.0.1"))
        self.assertFalse(again.is_trusted("not-an-ip"))

    def test_idempotent_update_no_new_version(self):
        self.store.update(["10.0.0.0/8"])
        rules, changed = self.store.update(["10.0.0.0/8"])
        self.assertFalse(changed)
        self.assertEqual(rules.version, 1)

    def test_cas_conflict(self):
        self.store.update(["10.0.0.0/8"])
        with self.assertRaises(RulesVersionConflictError) as ctx:
            self.store.update(["192.168.0.0/16"], expected_version=0)
        self.assertEqual(ctx.exception.current_version, 1)
        # 用正确版本重试成功
        rules, changed = self.store.update(["192.168.0.0/16"], expected_version=1)
        self.assertTrue(changed)
        self.assertEqual(rules.version, 2)

    def test_invalid_network_leaves_file_untouched(self):
        self.store.update(["10.0.0.0/8"])
        before = Path(self.tmp, "proxy_rules.json").read_bytes()
        with self.assertRaises(ProxyRulesError):
            self.store.update(["bogus"])
        self.assertEqual(Path(self.tmp, "proxy_rules.json").read_bytes(), before)
        self.assertEqual(self.store.read().version, 1)

    def test_corrupt_file_raises_and_default_rules_safe(self):
        Path(self.tmp, "proxy_rules.json").write_text("{not json", encoding="utf-8")
        with self.assertRaises(ProxyRulesError):
            self.store.read()
        # 缺省规则不信任任何地址
        self.assertFalse(DEFAULT_RULES.is_trusted("10.0.0.1"))

    def test_concurrent_updates_serialized(self):
        # 多线程并发整表替换：版本号必须连续无重复
        errors = []

        def worker(net):
            try:
                self.store.update([net])
            except Exception as exc:  # noqa: BLE001
                errors.append(exc)

        threads = [
            threading.Thread(target=worker, args=(f"10.{i}.0.0/16",))
            for i in range(8)
        ]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(errors, [])
        final = self.store.read()
        self.assertEqual(final.version, 8)
        # 磁盘文件可解析且与内存一致
        on_disk = json.loads(Path(self.tmp, "proxy_rules.json").read_text())
        self.assertEqual(on_disk["version"], 8)


if __name__ == "__main__":
    unittest.main(verbosity=2)
