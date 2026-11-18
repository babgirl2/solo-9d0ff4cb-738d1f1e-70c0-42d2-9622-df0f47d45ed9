# api.local 证书热轮换演示（FastAPI + Python ssl）

值班场景：给 `api.local` 的 HTTPS 入口换证，不中断正在处理的请求。
另有前置 TCP 代理场景：HTTPS 入口支持 PROXY protocol v1，值班员可配置
可信代理网段，让入口看到真实采集器地址而不是代理地址。

## 组成

| 组件 | 技术 | 端口 | 职责 |
| --- | --- | --- | --- |
| `mgmt` | FastAPI + uvicorn | 8000 | 管理接口，`/docs` 上传 PEM 证书/私钥、查看现役指纹、维护可信代理网段 |
| `tls` | Python 标准库 `ssl` + `http.server` | 8443 | `api.local` HTTPS 演示服务，轮询热加载证书与代理规则，PROXY v1 归属 |
| 共享卷 `cert-data` | Docker volume | — | 原子化的证书版本与代理规则存储 `/data/certs` |

## 快速开始

```bash
docker compose up --build
# 管理接口（Swagger UI，可直接上传文件、配置可信代理网段）：
#   http://localhost:8000/docs
# HTTPS 演示服务（自签证书）：
curl -k https://localhost:8443/health
curl -k https://localhost:8443/whoami
curl -k https://localhost:8443/slow?seconds=5
```

首次启动自动生成覆盖 `api.local` 的自签演示证书 `v0`。

## PROXY protocol v1（前置 TCP 代理）

前置代理上线后，HTTPS 入口默认只能看到代理的地址。开启方式：值班员在
`/docs`（或 `PUT /proxy/rules`）把前置代理的网段加入可信列表，此后：

- **可信代理**（源 IP 命中网段）：必须在 TLS 握手前发送一行明文
  `PROXY TCP4 <客户端IP> <目的IP> <客户端端口> <目的端口>\r\n`
  （或 `TCP6`；`PROXY UNKNOWN` 按规范接受、按对端归属）。
  `/whoami` 同时返回连接对端（`peer`）与真实客户端（`client`）。
- **直连**（源 IP 不在网段）：按 TCP 对端归属，与未开启时一致。
- **拒绝**：非可信来源发送任何 `PROXY ` 头（伪造）、可信代理不发头、
  头损坏/超长/地址族不符/端口越界，一律关闭连接并记日志。
- **不阻塞**：代理头等待（`PROXY_HEADER_TIMEOUT`，默认 5s）与 TLS 握手
  都在每连接线程里进行，慢头不会卡住 accept 主循环和其他连接。
- **一致性**：每条连接接入时抓取一版规则快照，全程只按它归属；
  规则热切换不影响已接入连接；规则文件原子落盘，写入失败或重启后
  沿用最后一份完整规则。缺省（从未配置）不信任任何网段。

本地演示（`./run_local.sh` 或 compose 启动后）：

```bash
# 1. 值班员配置可信网段（也可在 /docs 页面操作）
curl -X PUT http://127.0.0.1:8000/proxy/rules \
  -H 'Content-Type: application/json' \
  -d '{"networks": ["127.0.0.0/8"]}'
# 2. 模拟前置代理：先发明文头，再在同一连接上完成 TLS 握手
python scripts/proxy_demo.py --client-ip 203.0.113.7 --client-port 40000
# 3. 此时直连会被拒绝（本机已属“可信代理”，缺头）：
curl -k https://127.0.0.1:8443/whoami   # 连接被关闭
# 4. 恢复直连模式
curl -X PUT http://127.0.0.1:8000/proxy/rules \
  -H 'Content-Type: application/json' -d '{"networks": []}'
```

若 curl 版本支持，也可用 `curl -k --haproxy-protocol https://127.0.0.1:8443/whoami`
观察代理头生效（curl 会以真实本机地址构造 v1 头）。

## 换证规则（不满足任意一条即 400，旧证书继续服务）

1. PEM 可解析，私钥为无加密 PEM；
2. 私钥与叶子证书公钥匹配；
3. 叶子证书 SAN 覆盖 `api.local`（支持 `*.local` 通配）；
4. 证书当前处于有效期内；
5. 落盘前再用 `ssl.SSLContext.load_cert_chain` 试加载，OpenSSL 不接受即拒绝。

## API

| 方法 | 路径 | 说明 |
| --- | --- | --- |
| GET | `/certificates/current` | 现役版本号、SHA256 指纹、有效期、SAN |
| GET | `/certificates/versions` | 所有已完整保存的版本 |
| POST | `/certificates/rotate` | multipart 上传 `cert`（PEM 链）、`key`（PEM 私钥）、可选 `expected_version` |
| GET | `/proxy/rules` | 当前可信代理网段、规则版本、更新时间 |
| PUT | `/proxy/rules` | JSON 整表替换 `networks`（CIDR 列表），可选 `expected_version` 做 CAS |

```bash
curl -k -X POST http://localhost:8000/certificates/rotate \
  -F cert=@new.pem -F key=@new.key
# 乐观锁/CAS：发起时看到的版本号，过期则 409
curl -k -X POST http://localhost:8000/certificates/rotate \
  -F cert=@new.pem -F key=@new.key -F expected_version=2
```

## 不中断与一致性设计

- **新握手用新证，老连接跑完老请求**：TLS 服务每条新连接从当前
  `SSLContext` 包装；上下文热切换后，已建立连接仍持有旧上下文。
  `ThreadingHTTPServer` 每连接一线程，`/slow` 可验证在途请求不受影响。
- **原子落盘**：新版本先写临时目录（含 fsync）并试加载，再
  `os.replace` 切换 `current.json`；失败清理半成品，绝不触碰现役版本。
  代理规则 `proxy_rules.json` 同样原子替换，写入失败沿用最后完整规则。
- **交错保护（CAS）**：`expected_version` 与现役版本不符返回 409；
  较早发起的写入无法覆盖较晚已成功的版本。并发写由 `fcntl.flock` 串行化。
- **重启语义**：进程重启后读取最后完整保存的 `current.json` 与
  `proxy_rules.json`；规则文件损坏时 TLS 侧保留内存中最后一份完整规则。
- **PROXY 归属**：每条连接只在接入时读取一次规则快照；头解析严格按
  v1 规范（107 字节上限、CRLF、地址族与端口校验），窥视用 `MSG_PEEK`
  实现，直连 TLS 流量一个字节都不会被误吞。

## 测试

```bash
pip install -r requirements.txt
PYTHONPATH=. python -m unittest tests.test_cert_store -v   # 证书：单元/并发
PYTHONPATH=. python -m unittest tests.test_proxy -v        # 代理：解析/规则存储
PYTHONPATH=. python -m unittest tests.test_e2e -v          # 证书：端到端（真实进程）
PYTHONPATH=. python -m unittest tests.test_proxy_e2e -v    # 代理：端到端（真实进程）
```

证书 E2E 覆盖：换证生效、在途慢请求不中断、CAS 交错 409、三类校验失败回退、重启恢复。
代理 E2E 覆盖：伪造头拒绝、可信代理缺头/坏头拒绝、TCP4/TCP6/UNKNOWN 归属、
慢头不阻塞其他连接、规则热切换与连接交错（每条连接一版规则）、重启沿用规则。

## 目录

```
app/cert_store.py     校验、版本化持久化、CAS、并发锁
app/tls_service.py    ssl 热加载 HTTPS 服务（/health、/slow、/whoami），PROXY v1 接入
app/proxy_protocol.py PROXY v1 头解析与带超时的连接级读取
app/proxy_rules.py    可信代理网段规则：校验、原子落盘、热加载快照
app/main.py           FastAPI 管理接口（证书 + 代理规则）
scripts/proxy_demo.py 本地代理头演示客户端
tests/                单元与端到端测试
docker-compose.yml    mgmt + tls 双服务，共享 cert-data 卷
```
