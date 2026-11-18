"""PROXY protocol v1 端到端测试：真实进程启动管理面与 TLS 服务。

覆盖：
  P-1  默认无可信网段：直连 /whoami 按对端归属；管理面可查到空规则；
  P-2  非可信来源伪造 PROXY 头 → 拒绝连接；
  P-3  管理面规则维护：非法 CIDR 400、CAS 409、整表替换生效、/docs 可见；
  P-4  可信代理：有效 TCP4/TCP6 头按头归属；缺头拒绝；损坏头拒绝；UNKNOWN 按对端归属；
  P-5  慢头不阻塞其他连接；超时后慢头连接被关闭；
  P-6  规则交错：每条连接只按接入时的一版规则归属，已接入连接照常完成请求；
  P-7  重启 TLS 服务后沿用最后完整保存的规则。
"""

from __future__ import annotations

import json
import os
import socket
import ssl
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT))
# 支持 `python -I`：隔离模式忽略 PYTHONPATH，显式加入外部依赖目录（若存在）
_deps = Path("/tmp/pydeps")
if _deps.is_dir():
    sys.path.insert(0, str(_deps))

from tests.helpers import (  # noqa: E402
    get_rules,
    http_get,
    https_get_on_sock,
    open_tls_with_proxy_header,
    proxy_v1_line,
    put_rules,
    tls_handshake_fingerprint,
    whoami_via_proxy,
)

HEADER_TIMEOUT = 2.0  # 测试用短超时，慢头用例不必久等


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class ProxyE2ETestCase(unittest.TestCase):
    procs: list[subprocess.Popen] = []
    log_handles: list = []
    data_dir: str = ""
    mgmt_port = 0
    tls_port = 0
    log_dir = ""

    @classmethod
    def setUpClass(cls):
        cls.data_dir = tempfile.mkdtemp(prefix="proxy-e2e-data-")
        cls.log_dir = tempfile.mkdtemp(prefix="proxy-e2e-logs-")
        cls.mgmt_port = free_port()
        cls.tls_port = free_port()
        cls._spawn_mgmt()
        cls._wait_http(f"http://127.0.0.1:{cls.mgmt_port}/health", timeout=30)
        cls._spawn_tls()
        cls._wait_tls(timeout=30)

    @classmethod
    def _base_env(cls):
        env = os.environ.copy()
        env["CERT_DATA_DIR"] = cls.data_dir
        env["CERT_POLL_INTERVAL"] = "0.3"
        env["PROXY_HEADER_TIMEOUT"] = str(HEADER_TIMEOUT)
        extra_paths = [str(REPO_ROOT)] + [
            p for p in sys.path if p and Path(p).is_dir() and p != str(REPO_ROOT)
        ]
        env["PYTHONPATH"] = os.pathsep.join(dict.fromkeys(extra_paths))
        return env

    @classmethod
    def _spawn_mgmt(cls):
        cls._spawn(
            [sys.executable, "-m", "uvicorn", "app.main:app",
             "--host", "127.0.0.1", "--port", str(cls.mgmt_port)],
            cls._base_env(),
            "mgmt.log",
        )

    @classmethod
    def _spawn_tls(cls):
        cls._spawn(
            [sys.executable, "-m", "app.tls_service"],
            {**cls._base_env(), "TLS_HOST": "127.0.0.1", "TLS_PORT": str(cls.tls_port)},
            "tls.log",
        )

    @classmethod
    def _spawn(cls, cmd, env, log_name):
        log = open(Path(cls.log_dir) / log_name, "ab")
        cls.log_handles.append(log)
        proc = subprocess.Popen(
            cmd, cwd=str(REPO_ROOT), env=env, stdout=log, stderr=subprocess.STDOUT
        )
        cls.procs.append(proc)
        return proc

    @classmethod
    def _wait_http(cls, url, timeout=20):
        import urllib.request

        deadline = time.time() + timeout
        last_err = None
        while time.time() < deadline:
            try:
                urllib.request.urlopen(url, timeout=2).read()
                return
            except Exception as exc:  # noqa: BLE001
                last_err = exc
                time.sleep(0.3)
        raise RuntimeError(f"管理面未就绪: {last_err}")

    @classmethod
    def _wait_tls(cls, timeout=20):
        deadline = time.time() + timeout
        last_err = None
        while time.time() < deadline:
            try:
                tls_handshake_fingerprint(cls.tls_port)
                return
            except Exception as exc:  # noqa: BLE001
                last_err = exc
                time.sleep(0.3)
        raise RuntimeError(f"TLS 服务未就绪: {last_err}")

    @classmethod
    def tearDownClass(cls):
        for proc in cls.procs:
            proc.terminate()
        for proc in cls.procs:
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()
        for handle in cls.log_handles:
            handle.close()

    # ------------------------------------------------------------------ #
    # 工具
    # ------------------------------------------------------------------ #

    def _wait_rules_version(
        self, version: int, proxy_line: bytes | None = None, timeout: float = 10.0
    ) -> None:
        """轮询直到 TLS 入口按指定规则版本归属新连接（热加载完成）。

        proxy_line 须按目标规则选择：规则信任 127.0.0.0/8 时探测连接必须
        携带有效代理头，否则探测本身就会被拒绝。
        """
        deadline = time.time() + timeout
        seen = None
        while time.time() < deadline:
            try:
                _, body = whoami_via_proxy(self.tls_port, proxy_line)
                seen = body["rules_version"]
                if seen == version:
                    return
            except Exception:  # noqa: BLE001
                pass
            time.sleep(0.2)
        self.fail(f"TLS 入口未在 {timeout}s 内热加载到规则 v{version}，最后见到: {seen}")

    def _current_rules_version(self) -> int:
        status, rules = get_rules(self.mgmt_port)
        self.assertEqual(status, 200, rules)
        return rules["version"]

    def _expect_rejected(self, proxy_line: bytes | None) -> None:
        """连接应在代理头阶段被拒绝：TLS 握手无法完成。"""
        with self.assertRaises((ssl.SSLError, ConnectionError, OSError)):
            open_tls_with_proxy_header(self.tls_port, proxy_line, timeout=HEADER_TIMEOUT + 3)

    # ------------------------------------------------------------------ #

    def test_01_direct_whoami_and_default_rules(self):
        # 管理面：默认空规则（不信任任何代理）
        status, rules = get_rules(self.mgmt_port)
        self.assertEqual(status, 200)
        self.assertEqual(rules["version"], 0)
        self.assertEqual(rules["networks"], [])
        self.assertEqual(rules["source"], "default")

        # 直连：client == peer == 127.0.0.1，未经代理
        status, body = whoami_via_proxy(self.tls_port, None)
        self.assertEqual(status, 200)
        self.assertEqual(body["peer"]["ip"], "127.0.0.1")
        self.assertEqual(body["client"]["ip"], "127.0.0.1")
        self.assertFalse(body["via_proxy"])
        self.assertIsNone(body["proxy_protocol"])
        self.assertEqual(body["rules_version"], 0)

    def test_02_forged_header_from_untrusted_rejected(self):
        # 当前无可信网段，任何 PROXY 头都是伪造
        self._expect_rejected(proxy_v1_line(src_ip="203.0.113.7"))
        # 服务仍然健康：正常直连不受影响
        status, body = whoami_via_proxy(self.tls_port, None)
        self.assertEqual(status, 200)
        self.assertFalse(body["via_proxy"])

    def test_03_rules_management_via_mgmt_api(self):
        # /docs 与 openapi 可见新端点
        status, spec = http_get(self.mgmt_port, "/openapi.json")
        self.assertEqual(status, 200)
        self.assertIn("/proxy/rules", spec["paths"])

        # 非法 CIDR → 400，规则不变
        status, payload = put_rules(self.mgmt_port, ["not-a-cidr"])
        self.assertEqual(status, 400, payload)
        self.assertIn("not-a-cidr", payload["detail"])
        _, rules = get_rules(self.mgmt_port)
        self.assertEqual(rules["version"], 0)

        # 合法整表替换 → v1
        status, payload = put_rules(self.mgmt_port, ["10.8.0.0/16", "2001:db8::/32"])
        self.assertEqual(status, 200, payload)
        self.assertTrue(payload["changed"])
        self.assertEqual(payload["rules"]["version"], 1)
        self.assertEqual(payload["rules"]["networks"], ["10.8.0.0/16", "2001:db8::/32"])

        # 相同内容幂等：不产生新版本
        status, payload = put_rules(self.mgmt_port, ["10.8.0.0/16", "2001:db8::/32"])
        self.assertEqual(status, 200)
        self.assertFalse(payload["changed"])
        self.assertEqual(payload["rules"]["version"], 1)

        # CAS：过期 expected_version → 409
        status, payload = put_rules(
            self.mgmt_port, ["127.0.0.0/8"], expected_version=0
        )
        self.assertEqual(status, 409, payload)
        self.assertEqual(payload["detail"]["current_version"], 1)

        # CAS：正确版本 → 成功，v2；本用例把 127.0.0.0/8 设为可信，供后续用例使用
        status, payload = put_rules(
            self.mgmt_port, ["127.0.0.0/8"], expected_version=1
        )
        self.assertEqual(status, 200, payload)
        self.assertEqual(payload["rules"]["version"], 2)

        # 磁盘上是完整可解析的规则文件
        on_disk = json.loads(
            (Path(self.data_dir) / "proxy_rules.json").read_text(encoding="utf-8")
        )
        self.assertEqual(on_disk["version"], 2)
        self.assertEqual(on_disk["networks"], ["127.0.0.0/8"])

        self._wait_rules_version(2, proxy_v1_line())

    def test_04_trusted_proxy_attribution(self):
        # 127.0.0.0/8 现为可信网段（test_03 设置）
        version = self._current_rules_version()
        self._wait_rules_version(version, proxy_v1_line())

        # (a) 有效 TCP4 头：/whoami 按头中地址归属实际客户端
        line = proxy_v1_line(src_ip="203.0.113.7", dst_ip="10.0.0.1", src_port=45123)
        status, body = whoami_via_proxy(self.tls_port, line)
        self.assertEqual(status, 200, body)
        self.assertEqual(body["client"]["ip"], "203.0.113.7")
        self.assertEqual(body["client"]["port"], 45123)
        self.assertEqual(body["peer"]["ip"], "127.0.0.1")
        self.assertTrue(body["via_proxy"])
        self.assertEqual(body["proxy_protocol"], "TCP4")
        self.assertEqual(body["proxy_header"]["dst_ip"], "10.0.0.1")
        self.assertEqual(body["rules_version"], version)

        # (b) 有效 TCP6 头
        line6 = proxy_v1_line(
            src_ip="2001:db8::7", dst_ip="2001:db8::1", src_port=443, proto="TCP6"
        )
        status, body = whoami_via_proxy(self.tls_port, line6)
        self.assertEqual(status, 200, body)
        self.assertEqual(body["client"]["ip"], "2001:db8::7")
        self.assertEqual(body["proxy_protocol"], "TCP6")

        # (c) UNKNOWN：按 TCP 对端归属
        status, body = whoami_via_proxy(self.tls_port, b"PROXY UNKNOWN\r\n")
        self.assertEqual(status, 200, body)
        self.assertTrue(body["via_proxy"])
        self.assertEqual(body["proxy_protocol"], "UNKNOWN")
        self.assertEqual(body["client"]["ip"], "127.0.0.1")

        # (d) 可信代理缺头：直接发 TLS → 拒绝
        self._expect_rejected(None)

        # (e) 损坏的头 → 拒绝
        for bad in (
            b"PROXY TCP4 999.1.1.1 10.0.0.1 1 2\r\n",   # 非法 IP
            b"PROXY TCP4 203.0.113.7 10.0.0.1 1\r\n",   # 字段不全
            b"PROXY BOGUS 1.2.3.4 10.0.0.1 1 2\r\n",    # 未知协议
            b"PROXY TCP4 203.0.113.7 10.0.0.1 1 2\n",   # 缺 CR
            b"PROXY TCP4 ::1 10.0.0.1 1 2\r\n",         # 地址族不符
        ):
            self._expect_rejected(bad)

        # 拒绝之后服务仍健康
        status, body = whoami_via_proxy(self.tls_port, line)
        self.assertEqual(status, 200)
        self.assertEqual(body["client"]["ip"], "203.0.113.7")

    def test_05_slow_header_does_not_block_others(self):
        version = self._current_rules_version()
        self._wait_rules_version(version, proxy_v1_line())

        # 慢头连接：只发半个头就停住
        slow = socket.create_connection(("127.0.0.1", self.tls_port), timeout=5)
        slow.sendall(b"PROXY TCP4 203.0.")
        try:
            # 慢头挂起期间，其他连接照常完成完整握手与请求
            status, body = whoami_via_proxy(
                self.tls_port, proxy_v1_line(src_ip="198.51.100.9")
            )
            self.assertEqual(status, 200)
            self.assertEqual(body["client"]["ip"], "198.51.100.9")

            # 超过代理头超时后，慢头连接被服务端关闭
            deadline = time.time() + HEADER_TIMEOUT + 4
            closed = False
            while time.time() < deadline:
                try:
                    if slow.recv(1) == b"":
                        closed = True
                        break
                except (ConnectionResetError, BrokenPipeError):
                    closed = True
                    break
                except socket.timeout:
                    break
            self.assertTrue(closed, "慢头连接未在超时后被关闭")
        finally:
            slow.close()

    def test_06_rules_change_interleaved_with_connection(self):
        # 当前规则信任 127.0.0.0/8；建立一条经代理头的 keep-alive 连接
        old_version = self._current_rules_version()
        self._wait_rules_version(old_version, proxy_v1_line())
        line = proxy_v1_line(src_ip="203.0.113.7", src_port=46000)
        ssock = open_tls_with_proxy_header(self.tls_port, line)
        try:
            status, body = https_get_on_sock(ssock, "/whoami", keep_alive=True)
            self.assertEqual(status, 200)
            first = json.loads(body.decode())
            self.assertTrue(first["via_proxy"])
            self.assertEqual(first["rules_version"], old_version)

            # 值班员把规则改为“不信任任何代理”
            status, payload = put_rules(self.mgmt_port, [])
            self.assertEqual(status, 200, payload)
            new_version = payload["rules"]["version"]
            self.assertEqual(new_version, old_version + 1)
            self._wait_rules_version(new_version)

            # 已接入的连接仍按接入时的旧规则归属，请求照常完成
            status, body = https_get_on_sock(ssock, "/whoami", keep_alive=True)
            self.assertEqual(status, 200)
            second = json.loads(body.decode())
            self.assertTrue(second["via_proxy"])
            self.assertEqual(second["client"]["ip"], "203.0.113.7")
            self.assertEqual(second["rules_version"], old_version)

            # 新连接按新规则：伪造头（此时已无可信网段）→ 拒绝
            self._expect_rejected(proxy_v1_line(src_ip="203.0.113.99"))
            # 新直连 → 按对端归属
            status, body = whoami_via_proxy(self.tls_port, None)
            self.assertEqual(status, 200)
            self.assertFalse(body["via_proxy"])
            self.assertEqual(body["rules_version"], new_version)
        finally:
            ssock.close()

    def test_07_restart_keeps_last_complete_rules(self):
        # 先写入一份非空规则
        status, payload = put_rules(self.mgmt_port, ["127.0.0.0/8"])
        self.assertEqual(status, 200, payload)
        version = payload["rules"]["version"]
        self._wait_rules_version(version, proxy_v1_line())

        # 重启 TLS 进程
        tls_proc = self.procs[-1]
        tls_proc.terminate()
        tls_proc.wait(timeout=10)
        self.procs.pop()
        self.log_handles.pop().close()
        self._spawn_tls()
        # 等待进程就绪且热加载到重启前的规则版本：
        # 直连（缺头的“可信代理”）应被拒绝，带有效代理头才能通
        self._wait_rules_version(version, proxy_v1_line(), timeout=30)

        # 重启后规则仍是最后完整保存的版本，代理头归属照常工作
        status, body = whoami_via_proxy(
            self.tls_port, proxy_v1_line(src_ip="192.0.2.44", src_port=47000)
        )
        self.assertEqual(status, 200, body)
        self.assertEqual(body["client"]["ip"], "192.0.2.44")
        self.assertEqual(body["rules_version"], version)
        _, rules = get_rules(self.mgmt_port)
        self.assertEqual(rules["version"], version)
        self.assertEqual(rules["networks"], ["127.0.0.0/8"])

        # 收尾：恢复为不信任任何代理，避免影响其他测试类
        status, payload = put_rules(self.mgmt_port, [])
        self.assertEqual(status, 200, payload)
        self._wait_rules_version(payload["rules"]["version"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
