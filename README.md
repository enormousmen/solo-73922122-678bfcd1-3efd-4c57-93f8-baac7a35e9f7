# HTTPS 换根演练台（Root Rotation Drill）

在本地用 **FastAPI + Docker Compose** 搭一个“HTTPS 服务换根”演练环境：同站点同时具备
**现行链**（旧根 R1 体系）与**候选链**（新根 R2 体系），内置三类客户端信任配置
（**只信旧根 / 只信新根 / 两根都信**）。演练台用**真实 TLS 握手**逐条核对两条链，
分别返回失败的客户端组；探测期间可随时修改各组信任配置，而现行 HTTPS 服务始终正常响应。
只有当**两条链都能通过切换时登记的全部信任组**，控制面才允许把正式入口切到候选链，
否则保持现行链。

此外，控制面内置一个**真实的 OCSP 应答器**：`POST /ocsp` 接收无 nonce 的单证书
SHA-1 CertID DER 请求，按签发者+序列号匹配现有两张叶证书，用各自中间 CA 授权的
OCSP 应答证书签名并带 `nextUpdate`；值班员可经 API 吊销指定证书（首次时间幂等、
落盘持久、重启可查），应答 DER 在状态未变且未到期时字节级复用，签发失败返回
`tryLater` 且双链互不影响。OpenSSL 验签与吊销前后状态演示见
[`demo/ocsp_demo.sh`](demo/ocsp_demo.sh) 与[第 9 节](#9-ocsp-吊销查询与值班员吊销新增能力)。

> 适用场景：证书根轮换（root rotation）前的客户端信任普查与切换闸门演练，
> 让值班员在切换/回退前明确“哪些组必须补新根、补到什么程度”。

---

## 1. 演练拓扑

```
                         值班员 / 演示脚本 (curl / demo.sh / ocsp_demo.sh / requests.http)
                                        │  HTTP :8000  (控制面 API + OCSP)
                                        ▼
                         ┌───────────────────────────────┐
                         │  drill  (FastAPI 控制面)       │
                         │  - 信任组注册表(可改/可登记)    │
                         │  - 真实 TLS 握手探测引擎       │
                         │  - 切换闸门 / 回退 / 审计      │
                         │  - OCSP 应答器 POST /ocsp     │
                         │    (SHA-1 CertID 匹配两叶、    │
                         │     O1/O2 分链签名、DER 缓存)  │
                         │  - /api/ocsp/revoke 吊销(落盘) │
                         └───────┬───────────────┬───────┘
            真实 TLS 握手(每组×每链)│               │ 内部管理调用 X-Drill-Token
        SNI/主机名=site.local     │               ▼
              ┌───────────────────┴───────────────────────────────┐
              │  web  (FastAPI 目标站点, 同一份 app, 三个 TLS 监听) │
              │  :8443 canonical 正式入口 —— 链可运行时热切换      │
              │  :8445 current-ref  固定现行链 (旧根 R1→I1→leaf)   │
              │  :8444 candidate-ref 固定候选链 (新根 R2→I2→leaf)  │
              └───────────────────────────────────────────────────┘
                                        ▲
                         pki-init (一次性容器) 生成 PKI → ./pki/out
            根/中间/叶子/链文件/三个信任 bundle/两个 OCSP 应答证书/
            manifest.json（OCSP 吊销状态在 drill-state 卷）
```

三个监听口的设计是为了在**不影响现行服务**的前提下核对两条链：

| 端口（宿主映射均为 127.0.0.1） | 角色 | 证书链 |
| --- | --- | --- |
| `8443` | 正式入口 canonical，真实客户端访问的站点 | 初始=现行链；`/api/switch` 成功后热换为候选链；`/api/rollback` 换回 |
| `8445` | 现行链固定核对口 | 永远是现行链（切换后仍可核对/回退校验） |
| `8444` | 候选链固定预演口 | 永远是候选链（切换前即可核对） |

两个叶子证书的 SAN 完全一致：`site.local`、`www.site.local`、`current.site.local`、
`candidate.site.local`、`web`、`drill`、`localhost`、`127.0.0.1`，因此两条链的差异
**只有信任根**，符合“同站点换根”的语义。

## 2. PKI 与初始信任矩阵

`pki/generate_pki.py`（容器内由 `pki-init` 服务执行，也可本机直接跑）用 `cryptography`
生成 RSA-2048 / SHA-256 的完整两级 PKI，并产出三个客户端信任 bundle：

```
旧根 R1  Drill Old Root CA R1
  └─ 旧中间 I1  Drill Old Intermediate CA I1
       ├─ site.local 叶子  → chains/current-chain.pem   （现行链）
       └─ OCSP 应答 O1     Drill OCSP Responder O1 (Old Chain)
            EKU=id-kp-OCSPSigning，由 I1 签发 → ocsp/ocsp-old.crt.pem(.key)

新根 R2  Drill New Root CA R2
  └─ 新中间 I2  Drill New Intermediate CA I2
       ├─ site.local 叶子  → chains/candidate-chain.pem （候选链）
       └─ OCSP 应答 O2     Drill OCSP Responder O2 (New Chain)
            EKU=id-kp-OCSPSigning，由 I2 签发 → ocsp/ocsp-new.crt.pem(.key)

trust/old-only.pem = R1          （只信旧根组的初始 bundle）
trust/new-only.pem = R2          （只信新根组的初始 bundle）
trust/both.pem     = R1 + R2     （两根都信组的 bundle）
ocsp/ocsp-old-chain.pem = O1 + I1  （OpenSSL -verify_other 便捷链）
ocsp/ocsp-new-chain.pem = O2 + I2
```

OCSP 应答按查询命中的叶证书所属链选择签名者：现行链叶（I1 签发）的应答由 **O1**
签名，候选链叶（I2 签发）的应答由 **O2** 签名；应答 DER 内嵌入对应应答证书，
OpenSSL 用 `-issuer <中间> -CAfile <根> -verify_other ocsp/ocsp-*-chain.pem`
即可完成验签。

初始状态下，真实握手结果矩阵（本仓库自测实测，校验错误码 `20 = unable to get local
issuer certificate`）：

| 信任组 | 初始信任 | 现行链 :8445 | 候选链 :8444 | 切换闸门 |
| --- | --- | --- | --- | --- |
| `old-only` 只信旧根 | R1 | ✅ 200 | ❌ code 20（服务器出示 I2 链，组里没有 R2） | 阻塞 |
| `new-only` 只信新根 | R2 | ❌ code 20 | ✅ 200 | 阻塞 |
| `both` 两根都信 | R1+R2 | ✅ 200 | ✅ 200 | 通过 |

所以首次探测会得到：**现行链失败组 = `["new-only"]`；候选链失败组 = `["old-only"]`**。
这正是值班员换根前需要的补信任清单。

## 3. 闸门与切换语义（核心规则）

1. `POST /api/probe` 做观测性探测：对所选链（默认 current+candidate）与所选组
   （默认全部组）逐对执行真实 TLS 握手。
2. 每个握手使用**仅包含该组当前 `trusted_roots` 的 SSLContext**（`cadata` 载入 PEM，
   不使用系统信任库），开启主机名校验（SNI/主机名 `site.local`），握手成功后还在
   TLS 连接上发 `GET /healthz` 验证 HTTPS 确实响应。
3. 失败时返回标准化原因（校验码/`verify_message`/网络错误），并通过一次
   不校验的观测握手抓回服务器**实际出示的叶子签发者/指纹**，让报告可定位
   （例如“候选链出示的是 New Intermediate I2，而该组只信 R1”）。
4. `POST /api/switch`（别名 `/api/cutover`）在**切换当下重新执行闸门探测**：
   范围 = `current` + `candidate` 两条链 × 注册表中所有 `registered=true` 的组，
   使用各组**此刻**的信任配置。
   - 全部成功 → 带共享令牌调用 web 的 `POST /admin/chain {"chain":"candidate"}`，
     web 在同一个 `SSLContext` 上重新 `load_cert_chain` 热换链（只影响新握手，
     已建立连接不受影响），写审计 `cutover.applied`，返回 200。
   - 任一失败 → **不触碰 web**，返回 `409 gate_failed` 与完整报告
     （`decision=continue-current-chain`），写审计 `cutover.blocked`。
5. `POST /api/rollback` 对现行链做同样的登记组核对，通过后把 :8443 切回现行链；
   `force=true` 可紧急回退并记录 `rollback.forced`。
6. `POST /api/reset` 把三个内置组恢复初始信任并把正式入口切回现行链，使演示可重复。

信任修改持久化在 `STATE_DIR/trust-state.json`（Compose 命名卷 `drill-state`，
本机为 `.drill-state/`）；探测报告落盘 `STATE_DIR/probes/`，所有动作写
`STATE_DIR/audit.jsonl`，可经 `/api/audit`、`/api/probes` 回看。

## 4. 目录结构

```
.
├── Makefile                    # 常用目标：up/demo/ocsp-demo/test/e2e/local-up/clean
├── docker-compose.yml          # pki-init + web + drill 三服务编排（drill 同时提供 /ocsp）
├── .env.example                # 共享管理令牌与 OCSP_TTL_SECONDS 样例
├── README.md
├── docs/SELFTEST.md            # 交付前自测记录（命令与实测结果，含 OCSP 章节）
├── pki/
│   ├── Dockerfile              # pki-init 一次性镜像
│   └── generate_pki.py         # 两条链 + 两个 OCSP 应答证书 + 三个 bundle + manifest
├── services/
│   ├── web/                    # 目标 HTTPS 站点（FastAPI + 三 uvicorn 监听）
│   │   ├── Dockerfile / requirements.txt / healthcheck.py
│   │   └── web/{app,chain_manager,server}.py
│   └── drill/                  # 演练控制面（FastAPI）
│       ├── Dockerfile / requirements.txt / healthcheck.py
│       └── drill/{main,ocsp,probe,trust,audit,webadmin,config,pkiman,models}.py
├── demo/
│   ├── demo.sh                 # 29 项断言的端到端演示（curl，无 jq 依赖）
│   ├── ocsp_demo.sh            # 33 项断言的 OCSP 演示（OpenSSL 验签 + 吊销前后/缓存/tryLater）
│   └── requests.http           # REST Client / 手动请求序列（含 OCSP 段与 curl 注释）
├── scripts/
│   ├── run_local.sh            # 无 Docker 时本机拉起整套栈
│   └── stop_local.sh
└── tests/
    ├── conftest.py
    ├── test_pki.py             # PKI 产物 + 真实 loopback 握手矩阵
    ├── test_trust.py           # 信任注册表/持久化/登记语义
    ├── test_probe_engine.py    # 探测引擎 + 闸门离线闭环
    ├── test_ocsp.py            # OCSP 协议/匹配/分链签名/缓存过期/吊销持久化/tryLater
    └── e2e_check.py            # 对活栈的 54 项端到端断言
```

## 5. 用 Docker Compose 启动（推荐）

前置：Docker Engine + Compose v2（本仓库在无 Docker 的构建环境中用同一份代码做了
原生等价自测，见 [docs/SELFTEST.md](docs/SELFTEST.md)）。

```bash
cd /workspace
cp .env.example .env            # 可选：修改 DRILL_ADMIN_TOKEN
docker compose up --build -d    # 首次会构建 pki/web/drill 三个镜像并生成 ./pki/out
docker compose ps               # 等待 rrd-web / rrd-drill 成为 healthy
docker compose logs -f drill web
```

发布到宿主机（仅绑定 127.0.0.1）：

- 控制面 API：<http://127.0.0.1:8000>（交互式文档 `/docs`）
- **OCSP 应答端点：`POST http://127.0.0.1:8000/ocsp`**（别名 `/api/ocsp`，原始 DER 请求/应答）
- 正式入口：`https://127.0.0.1:8443`
- 候选链核对口：`https://127.0.0.1:8444`
- 现行链核对口：`https://127.0.0.1:8445`
- 宿主机可用的信任 bundle：`pki/out/trust/{old-only,new-only,both}.pem`
- 宿主机可用的 OCSP 材料：`pki/out/ocsp/ocsp-{old,new}.crt.pem` 与
  `ocsp-{old,new}-chain.pem`（应答证书 + 中间 CA）

一键演示（自动复位并走完“首探→拦截→改信任→再探→补齐→换链→复核→回退→审计”）：

```bash
./demo/demo.sh
```

OCSP 专项演示（OpenSSL 构造请求/验签、吊销前后状态、缓存 DER 复用、重复吊销幂等、
重启持久化由 pytest/独立脚本覆盖、未知证书 unauthorized、签发故障 tryLater）：

```bash
./demo/ocsp_demo.sh        # 33/33 断言；可用 DRILL_BASE/PKI_DIR 覆盖地址与 PKI 目录
```

或在 VS Code / JetBrains 中打开 `demo/requests.http` 逐条发送；也可手动执行
下面的关键请求。停止与清理：

```bash
docker compose down             # 保留 drill-state 卷与 ./pki/out
docker compose down -v          # 同时删除信任状态卷（PKI 在 bind 目录，需手动 rm -rf pki/out）
```

## 6. 本机无 Docker 启动（同一套代码）

```bash
python3 -m venv .venv
.venv/bin/pip install -r services/web/requirements.txt -r services/drill/requirements.txt
PYTHON=$PWD/.venv/bin/python ./scripts/run_local.sh   # 生成 PKI、启动 web+drill、等待就绪
./demo/demo.sh                                        # 默认即 127.0.0.1 端口
.venv/bin/python -I tests/e2e_check.py                # 54 项端到端断言
.venv/bin/python -I -m pytest tests -q                # 19 个单元/集成测试（含 11 个 OCSP）
./demo/ocsp_demo.sh                                    # 33 项 OCSP/OpenSSL 断言
./scripts/stop_local.sh
```

> 若系统 Python 缺少 `venv/ensurepip`（如 Debian 精简环境），可用
> `python3 /tmp/get-pip.py --user --break-system-packages` 引导 pip 后安装
> `virtualenv` 再建虚拟环境；本仓库自测即采用 `/tmp/drill-venv`。

## 7. 演示请求（手动版）

```bash
D=http://127.0.0.1:8000; S=https://127.0.0.1:8443; CA=pki/out/trust

# 0) 复位（可选，保证从初始矩阵开始）
curl -sS -X POST $D/api/reset -H 'Content-Type: application/json' -d '{}'

# 1) 查看三个信任组
curl -sS $D/api/groups | python3 -m json.tool

# 2) 两条链 × 全部组的真实握手核对（返回每组每条链的成败与原因）
curl -sS -X POST $D/api/probe -H 'Content-Type: application/json' \
  -d '{"chains":["current","candidate"]}' | python3 -m json.tool

# 3) 补齐前换链 -> 409 gate_failed，现行链不动
curl -sS -i -X POST $D/api/switch -H 'Content-Type: application/json' -d '{}'

# 4) 探测期间改信任：old-only 组补上新根
curl -sS -X PUT $D/api/groups/old-only/trust -H 'Content-Type: application/json' \
  -d '{"roots":["old","new"]}'

# 5) 再探：候选链全绿，现行链仍卡 new-only；再次 switch 仍 409
curl -sS -X POST $D/api/probe -H 'Content-Type: application/json' \
  -d '{"chains":["current","candidate"]}'

# 6) new-only 组也补上旧根（双根过渡态，保证切换与回退都不断连）
curl -sS -X PUT $D/api/groups/new-only/trust -H 'Content-Type: application/json' \
  -d '{"roots":["old","new"]}'

# 7) 闸门通过后换链（switch 内部会再做一次全量闸门探测）
curl -sS -X POST $D/api/switch -H 'Content-Type: application/json' -d '{}'

# 8) 用真实 curl + bundle 复核正式入口已呈现候选链
curl -sS --cacert $CA/both.pem      $S/ | python3 -m json.tool   # active_chain=candidate, issuer=I2
curl -sS --cacert $CA/new-only.pem  $S/healthz                   # 200
curl -sS --cacert $CA/old-only.pem $S/healthz                    # 预期失败：未补齐的旧根客户端

# 9) 回退到现行链
curl -sS -X POST $D/api/rollback -H 'Content-Type: application/json' -d '{}'
curl -sS --cacert $CA/old-only.pem $S/healthz                     # 再次 200

# 10) 审计与历史报告
curl -sS "$D/api/audit?limit=50" | python3 -m json.tool
curl -sS $D/api/probes | python3 -m json.tool
```

也可以登记第四个客户端组参与闸门（切换时登记的全部组都会被考核）：

```bash
curl -sS -X POST $D/api/groups -H 'Content-Type: application/json' \
  -d '{"id":"pos-v2","name":"POS 终端组 v2","roots":["old","new"],"description":"门店收银机"}'
```

## 8. 控制面 API 一览

| 方法 | 路径 | 说明 |
| --- | --- | --- |
| GET | `/api/health` | 控制面存活 |
| GET | `/api/state` | web 现行链状态 + 全部组 + 最近审计 |
| GET/POST | `/api/groups` | 列出 / 登记信任组 |
| GET | `/api/groups/{id}` | 组详情 |
| PUT | `/api/groups/{id}/trust` | **探测期间修改信任根集合** `{"roots":["old","new"]}` |
| POST | `/api/groups/{id}/trust/reset` | 恢复该组默认信任 |
| PATCH | `/api/groups/{id}` | `{"registered":false}` 移出/纳入切换闸门 |
| DELETE | `/api/groups/{id}` | 删除自定义组（内置三组不可删） |
| POST | `/api/probe` | 真实握手探测；体 `{"chains":[...],"group_ids":[...],"save":true}` |
| GET | `/api/probes[/{id}]` | 历史探测报告 |
| POST | `/api/switch`、`/api/cutover` | **闸门换候选链**（失败 409） |
| POST | `/api/rollback` | 闸门回退现行链（`{"force":true}` 紧急回退） |
| POST | `/api/reset` | 演练复位（信任组+正式链；同时清空 OCSP 吊销/缓存/故障） |
| GET | `/api/audit?limit=` | 审计轨迹 |
| POST | `/ocsp`（别名 `/api/ocsp`） | **OCSP 应答**：body 为单证书、无 nonce、CertID=SHA-1 的 DER `OCSPRequest`；返回 DER `OCSPResponse`（`application/ocsp-response`）。未知证书 → OCSP `unauthorized(6)`；非 SHA-1/乱码 → `malformedRequest(1)`；签发失败 → `tryLater(3)` |
| POST | `/api/ocsp/revoke` | 值班员吊销叶证书：`{"cert":"current"\|"candidate"\|<serial>", "reason":"key-compromise", "note":"..."}`；重复吊销返回首次 `revoked_at` |
| GET | `/api/ocsp/status` | 两条链的叶/应答证书、TTL、缓存条目、吊销记录、故障开关与计数器 |
| GET | `/api/ocsp/revocations` | 持久化吊销记录（`STATE_DIR/ocsp-revocations.json`） |
| POST | `/api/ocsp/reset` | 清空 OCSP 吊销记录、DER 缓存与故障注入（可重复演示） |
| POST | `/api/ocsp/fault` | 演练故障注入：`{"chain":"current","fault":"sign_error"}` 使该链返回 tryLater；`"fault":"none"` 清除（仅进程内） |

web 目标自身的管理接口 `POST /admin/chain` 由 drill 以 `X-Drill-Token`
（环境变量 `DRILL_ADMIN_TOKEN`，默认 `drill-internal-token`）调用，不对外暴露文档。

OCSP 时间语义：应答 `thisUpdate=签发时刻`、`nextUpdate=now+OCSP_TTL_SECONDS`
（默认 300 秒，Compose 与本机均可经环境变量调整；自测过期时设 1–2 秒）。
缓存键为叶序列号，缓存值是**已签名的原始 DER**；仅当该证书吊销标记
（good 或首次吊销时间+原因）未变且 `now < nextUpdate` 时直接回原字节，
否则重新签名。吊销落盘文件为 `STATE_DIR/ocsp-revocations.json`
（Compose 中即命名卷 `drill-state` 的 `/data/ocsp-revocations.json`），
控制面进程重启后自动加载。

## 9. OCSP 吊销查询与值班员吊销（新增能力）

客户端可直接向控制面的 OCSP 端点查询两张演练叶证书的吊销状态。端点只接受
**单证书、无 nonce、CertID 哈希为 SHA-1** 的 DER POST（与 `openssl ocsp`
默认请求一致）；匹配依据是 CertID 中的签发者名称哈希、签发者公钥哈希与序列号，
命中 `pki/out/manifest.json` 里的 `current`/`candidate` 两张叶证书之一。

### 9.1 OpenSSL 请求演示（验签 + 吊销前后状态）

```bash
D=http://127.0.0.1:8000
P=pki/out

# 0) 可重复：清空 OCSP 吊销/缓存（不影响信任组与换链状态）
curl -sS -X POST $D/api/ocsp/reset -H 'Content-Type: application/json' -d '{}'

# 1) 用 OpenSSL 生成无 nonce、SHA-1 CertID 的单证书 DER 请求
openssl ocsp -no_nonce -sha1 -reqout /tmp/ocsp-current.der \
  -issuer $P/intermediates/old-intermediate.crt.pem \
  -cert   $P/leaf/site-current.crt.pem

# 2) 吊销前：curl 直接 POST 原始 DER，再用 OpenSSL 验签/读状态
curl -sS -X POST $D/ocsp -H 'Content-Type: application/ocsp-request' \
  --data-binary @/tmp/ocsp-current.der -o /tmp/ocsp-before.der
openssl ocsp -respin /tmp/ocsp-before.der -text \
  -issuer $P/intermediates/old-intermediate.crt.pem \
  -cert   $P/leaf/site-current.crt.pem \
  -CAfile $P/roots/old-root.crt.pem \
  -verify_other $P/ocsp/ocsp-old-chain.pem
#   -> "Response verify OK"  且  ".../site-current.crt.pem: good"
#   -> OCSP Response Data 中 Hash Algorithm: sha1，含 This/Next Update

# 也可以让 OpenSSL 客户端一次性完成“构造请求→POST→验签”：
openssl ocsp -no_nonce -text -url $D/ocsp \
  -issuer $P/intermediates/old-intermediate.crt.pem \
  -cert   $P/leaf/site-current.crt.pem \
  -CAfile $P/roots/old-root.crt.pem \
  -verify_other $P/ocsp/ocsp-old-chain.pem

# 3) 值班员吊销现行链叶证书（cert 也可传十进制/0x 序列号）
curl -sS -X POST $D/api/ocsp/revoke -H 'Content-Type: application/json' \
  -d '{"cert":"current","reason":"key-compromise","note":"值班员吊销演示"}'
# 重复调用返回 already_revoked=true，revocation.revoked_at 与首次完全相同

# 4) 吊销后同一请求再查 -> Cert Status: revoked（Revocation Time/Reason），验签仍 OK
curl -sS -X POST $D/ocsp -H 'Content-Type: application/ocsp-request' \
  --data-binary @/tmp/ocsp-current.der -o /tmp/ocsp-after.der
openssl ocsp -respin /tmp/ocsp-after.der -text \
  -issuer $P/intermediates/old-intermediate.crt.pem \
  -cert   $P/leaf/site-current.crt.pem \
  -CAfile $P/roots/old-root.crt.pem \
  -verify_other $P/ocsp/ocsp-old-chain.pem
#   -> ".../site-current.crt.pem: revoked"
#      Cert Status: revoked / Revocation Reason: keyCompromise (0x1)

# 5) 另一条链（候选链 I2→O2）照常查询 = good
openssl ocsp -no_nonce -text -url $D/ocsp \
  -issuer $P/intermediates/new-intermediate.crt.pem \
  -cert   $P/leaf/site-candidate.crt.pem \
  -CAfile $P/roots/new-root.crt.pem \
  -verify_other $P/ocsp/ocsp-new-chain.pem

# 6) 未知证书 -> OCSP unauthorized（响应 DER 为 30 03 0a 01 06）
openssl req -x509 -newkey rsa:2048 -keyout /tmp/u.key -out /tmp/u.crt \
  -days 2 -nodes -subj '/CN=unknown.example'
openssl ocsp -no_nonce -sha1 -reqout /tmp/req-u.der -issuer /tmp/u.crt -cert /tmp/u.crt
curl -sS -X POST $D/ocsp -H 'Content-Type: application/ocsp-request' \
  --data-binary @/tmp/req-u.der -o /tmp/resp-u.der
openssl ocsp -respin /tmp/resp-u.der -text   # -> Responder Error: unauthorized (6)

# 7) 签发故障演练：current 链 tryLater(3)，candidate 不受影响
curl -sS -X POST $D/api/ocsp/fault -H 'Content-Type: application/json' \
  -d '{"chain":"current","fault":"sign_error"}'
curl -sS -X POST $D/ocsp -H 'Content-Type: application/ocsp-request' \
  --data-binary @/tmp/ocsp-current.der | od -An -tx1   # 30 03 0a 01 03 = tryLater
curl -sS -X POST $D/api/ocsp/fault -H 'Content-Type: application/json' \
  -d '{"chain":"current","fault":"none"}'
```

一键脚本把上述流程（含缓存字节复用、重复吊销时间幂等、故障隔离、审计/落盘核对）
固化为 33 项断言：`./demo/ocsp_demo.sh`（或 `make ocsp-demo`）。

### 9.2 缓存与过期语义

- 进程内按叶序列号缓存**已签名 DER 原文**；命中条件是“吊销标记未变
  （`good` 或 `revoked:<首次时间>:<原因>`）且 `now < nextUpdate`”。
  连续两次相同请求的响应 `sha256` 一致（演示第 3 节实测）。
- 吊销新证书会立即移除该链缓存，下一次查询重新签名为 revoked；重复吊销不改状态、
  不清缓存。
- `nextUpdate` 到期后下一次查询重新签名，`thisUpdate/nextUpdate` 推进、DER 变化，
  新 DER 再次进入缓存。自测用 `OCSP_TTL_SECONDS=2` 实测过完整过期周期
  （见 [docs/SELFTEST.md](docs/SELFTEST.md) 第 7 节）。
- 吊销记录原子写入 `STATE_DIR/ocsp-revocations.json`；重启 drill 进程/容器后
  自动加载，吊销时间沿用首次值（已由 pytest 新服务重载测试与“全新进程挂同一
  状态目录”的跨进程 HTTP 复验覆盖；本沙箱禁止 kill，字面重启循环留待 Docker
  主机 `docker compose restart drill` 复验，见 docs/SELFTEST.md 7.3）。

### 9.3 失败语义

- 请求 DER 无法解析或 CertID 不是 SHA-1：返回 OCSP `malformedRequest(1)`。
- CertID 不匹配两张已知叶证书：返回 OCSP `unauthorized(6)`（HTTP 仍为 200，
  状态在 OCSP 响应体中，符合 OCSP-over-HTTP 惯例）。
- 应答构建/签名抛错（如应答私钥缺失、演练故障注入）：该请求返回
  `tryLater(3)`，错误不缓存；两条链的签名器与缓存相互独立，另一链照常应答。
  `/api/ocsp/fault` 是仅进程内生效的演练开关，重启即消失。

## 10. 实现要点与设计取舍

- **真实握手而非模拟**：探测走 `ssl` + 原生 socket + 完整证书链验证（TLS 1.3 协商实测），
  失败码与 OpenSSL 一致；单元测试用本机 loopback TLS 服务器复现同一矩阵。
- **热换链已实测**：uvicorn 0.55 起通过 `ssl_context_factory` 注入自建
  `SSLContext`；切换时对同一 context 再次 `load_cert_chain`，新握手立即出示新链
  （交付前用独立实验与 e2e 双重验证签发者从 I1 变 I2）。
- **三监听口**换取“切换前可核对候选链、切换后可核对现行链”，避免用重启/改 DNS
  等重手段干扰演练；生产中对应的是 staging 入口 / 双链 endpoint / 灰度监听。
- **闸门在切换瞬间重算**，不依赖上一次 `/api/probe` 的缓存结果；信任配置的任何
  中途修改都会被下一次探测/切换立即采用。
- **安全边界**：这是本地演练台，控制面默认只绑定 `127.0.0.1`；管理令牌为共享
  默认值，仅用于容器内网 drill→web。证书为一次性演练 PKI，**不得**用于生产。
- **OCSP 与缓存语义**：OCSP 应答直接用 `cryptography` 的 OCSP 构建器生成
  （SHA-1 CertID 与请求对齐、SHA-256 签应答），每条链使用各自中间 CA 签发的
  EKU=OCSPSigning 应答证书，应答内嵌该证书；错误状态（unauthorized/tryLater/
  malformedRequest）用 `build_unsuccessful` 编码。缓存的是**签名后的原始 DER**
  而非解析对象，因此缓存命中时线路上的字节与首次完全一致；缓存有效性只看吊销
  标记与 `nextUpdate`，吊销写入与缓存失效在同一把锁内完成，重复吊销不改变标记。
  单链签名失败被捕获为该链的 `tryLater`，不影响另一链的独立签名器与缓存。

## 11. 自测结果（摘要）

交付前在本仓库所在环境（Python 3.11.2、OpenSSL 3.0.22、无 Docker 守护进程）
用独立 venv（fastapi 0.165.0 / uvicorn 0.55.0 / cryptography 51.0.0 /
pytest 9.2.0 / httpx 0.29.0）跑通同一套服务代码：

- `pytest tests -q` → **19 passed**（原 8 项 PKI/握手矩阵/信任/探测闸门测试 +
  新增 **11 项 OCSP 测试**：应答证书 EKU 与签发链、SHA-1 CertID 匹配与分链签名
  验签、非 SHA-1/乱码 malformed、未知/同签发者异序列号 unauthorized、
  缓存 DER 字节复用与假时钟过期重签、吊销幂等与落盘重启、缺密钥/故障注入
  tryLater 双链隔离、TestClient HTTP 全流程与审计）。
- `tests/e2e_check.py` 对活栈 → **54/54 checks passed**（换根故事无回归）。
- `demo/demo.sh` → **29/29 assertions passed，exit 0**（换根主流程无回归）。
- `demo/ocsp_demo.sh` 对原生活栈（真实 OpenSSL 3.0.22 经 HTTP 访问 `/ocsp`）
  → **33/33 assertions passed，exit 0**：吊销前 `good` + `Response verify OK`
  （O1/I1/R1 与 O2/I2/R2 各自验签）、两次应答 DER sha256 相同、首次吊销时间
  `2026-12-02T20:53:24.411410+00:00` 重复吊销不变、吊销后 `revoked` +
  keyCompromise、另一链 `good`、未知证书 DER `30030a0106` = unauthorized(6)、
  故障 DER `30030a0103` = tryLater(3) 且 candidate 照常 good、清故障后 revoked 恢复、
  审计含 `ocsp.revoke/ocsp.revoke_repeat`、状态文件含首次时间。
- 重启持久化：`tests/test_ocsp.py::test_revocation_survives_service_restart`
  以同一 `STATE_DIR` 新建服务实例（等价于新进程启动加载
  `ocsp-revocations.json`）断言吊销与首次时间仍在；另用一个**全新 drill 进程**
  （备用端口 18003、同一状态目录）做跨进程 HTTP 复验，返回
  `REVOKED` 且 revocationTime=`2026-12-02T20:55:26`（首次值）、
  `/api/ocsp/revocations count=1`、candidate `GOOD`。
- 应答过期实测：备用端口实例设 `OCSP_TTL_SECONDS=2`，窗口内两次应答 DER
  sha256 相同；等待 3 秒后重签 DER 变化且 `thisUpdate/nextUpdate` 推进，
  新 DER 再次被缓存（5/5 断言）。
- 本沙箱拒绝 `kill(2)`（同调用内子进程也无法信号化），故未做字面
  “kill 旧进程→重启”的活进程循环；该路径在 Docker 主机上对应
  `docker compose restart drill`，已在 [docs/SELFTEST.md](docs/SELFTEST.md)
  第 7.3/7.5 节如实记录并给出复验命令。
- `docker-compose.yml` 经 YAML 解析与构建上下文/Dockerfile/bind 源/依赖交叉校验通过；
  所有 shell `bash -n`、Python `compileall`、pyflakes（改动文件）通过。

完整命令与输出摘录见 **[docs/SELFTEST.md](docs/SELFTEST.md)**（含第 7 节 OCSP 专项记录）。

## 12. 余项与限制

1. **本环境没有 `docker` CLI / daemon**，因此 Compose 栈未在本机实际 `docker compose up`；
   已用完全相同的服务代码、依赖版本与启动入口（`python -m web.server` /
   `uvicorn drill.main:app`）做原生端到端验证（含 OCSP 全部新路径与真实 OpenSSL）。
   在有 Docker 的机器上请执行
   ```bash
   docker compose up --build -d
   docker compose ps
   ./demo/demo.sh && ./demo/ocsp_demo.sh
   ```
   做容器态复验（Compose 特有的服务名 `web` 已写入叶子 SAN，drill→web 管理调用与
   探测的主机名校验路径已按此设计；OCSP 端点与控制面同端口 8000，无需新增发布端口；
   pki-init 会用新生成器产出 `ocsp/` 应答证书，`--build` 后生效）。
2. 控制面 API 无登录鉴权（仅有 drill→web 的共享令牌；OCSP 吊销/故障接口与其余
   控制面一样默认只绑 `127.0.0.1`）；若要在多机/CI 中暴露，应加反向代理、认证与 TLS。
3. 演练 PKI 每次由 `pki-init`/生成器重新生成（新密钥与新序列号）；`drill-state` 里
   信任编辑按组 ID 存储、OCSP 吊销按**叶证书序列号**存储。`docker compose restart drill`
   或原生重启 drill（PKI 目录不变）后吊销状态完整保留；但若 `pki-init` 重新生成了
   PKI（如 `docker compose up --build` 重建 pki-init），旧序列号吊销记录不会自动
   对应新叶证书，演示前调用 `POST /api/ocsp/reset`（或 `./demo/ocsp_demo.sh` 开头
   自动复位）即可。这与既有“历史报告指纹对应旧 PKI”是同一类演练语义限制。
4. OCSP 实现聚焦题目要求的子集：单 CertID、SHA-1、无 nonce 请求；不解析/回显
   请求扩展（收到 nonce 也不报错，只是不回 nonce），不提供 OCSP GET（base64）传输、
   不做 CRL/OCSP 库式的多证书批量请求。故障注入接口 `/api/ocsp/fault` 是演练专用
   开关（仅内存、重启清除），生产部署不应暴露。
5. 未做浏览器端演示与压测；探测为每组每链一次握手（线程池并发 ≤8），OCSP 为同步
   签名 + 进程内缓存（RSA-2048 签名亚毫秒级），如需模拟大规模客户端可扩展批量探测。
6. 生产换根还涉及：新根分发与终端信任库更新、双链/双根过渡期、OCSP/CRL 与
   OCSP stapling、证书有效期与密钥轮换、负载均衡器/TLS 终结点配置等；本演练聚焦
   “信任组核对 + 闸门换链 + 证书吊销状态查询”这一值班决策环节。
