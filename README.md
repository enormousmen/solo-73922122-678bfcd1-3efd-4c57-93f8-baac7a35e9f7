# HTTPS 换根演练台（Root Rotation Drill）

在本地用 **FastAPI + Docker Compose** 搭一个“HTTPS 服务换根”演练环境：同站点同时具备
**现行链**（旧根 R1 体系）与**候选链**（新根 R2 体系），内置三类客户端信任配置
（**只信旧根 / 只信新根 / 两根都信**）。演练台用**真实 TLS 握手**逐条核对两条链，
分别返回失败的客户端组；探测期间可随时修改各组信任配置，而现行 HTTPS 服务始终正常响应。
只有当**两条链都能通过切换时登记的全部信任组**，控制面才允许把正式入口切到候选链，
否则保持现行链。

> 适用场景：证书根轮换（root rotation）前的客户端信任普查与切换闸门演练，
> 让值班员在切换/回退前明确“哪些组必须补新根、补到什么程度”。

---

## 1. 演练拓扑

```
                         值班员 / 演示脚本 (curl / demo.sh / requests.http)
                                        │  HTTP :8000  (控制面 API)
                                        ▼
                         ┌───────────────────────────────┐
                         │  drill  (FastAPI 控制面)       │
                         │  - 信任组注册表(可改/可登记)    │
                         │  - 真实 TLS 握手探测引擎       │
                         │  - 切换闸门 / 回退 / 审计      │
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
                         根/中间/叶子/链文件/三个信任 bundle/manifest.json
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
       └─ site.local 叶子  → chains/current-chain.pem   （现行链）

新根 R2  Drill New Root CA R2
  └─ 新中间 I2  Drill New Intermediate CA I2
       └─ site.local 叶子  → chains/candidate-chain.pem （候选链）

trust/old-only.pem = R1          （只信旧根组的初始 bundle）
trust/new-only.pem = R2          （只信新根组的初始 bundle）
trust/both.pem     = R1 + R2     （两根都信组的 bundle）
```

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
├── Makefile                    # 常用目标：up/demo/test/e2e/local-up/clean
├── docker-compose.yml          # pki-init + web + drill 三服务编排
├── .env.example                # 共享管理令牌样例
├── README.md
├── docs/SELFTEST.md            # 交付前自测记录（命令与实测结果）
├── pki/
│   ├── Dockerfile              # pki-init 一次性镜像
│   └── generate_pki.py        # 两条链 + 三个 bundle + manifest 生成器
├── services/
│   ├── web/                    # 目标 HTTPS 站点（FastAPI + 三 uvicorn 监听）
│   │   ├── Dockerfile / requirements.txt / healthcheck.py
│   │   └── web/{app,chain_manager,server}.py
│   └── drill/                  # 演练控制面（FastAPI）
│       ├── Dockerfile / requirements.txt / healthcheck.py
│       └── drill/{main,probe,trust,audit,webadmin,config,pkiman,models}.py
├── demo/
│   ├── demo.sh                 # 29 项断言的端到端演示（curl，无 jq 依赖）
│   └── requests.http           # REST Client / 手动请求序列（含 curl 注释）
├── scripts/
│   ├── run_local.sh           # 无 Docker 时本机拉起整套栈
│   └── stop_local.sh
└── tests/
    ├── conftest.py
    ├── test_pki.py             # PKI 产物 + 真实 loopback 握手矩阵
    ├── test_trust.py           # 信任注册表/持久化/登记语义
    ├── test_probe_engine.py    # 探测引擎 + 闸门离线闭环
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
- 正式入口：`https://127.0.0.1:8443`
- 候选链核对口：`https://127.0.0.1:8444`
- 现行链核对口：`https://127.0.0.1:8445`
- 宿主机可用的信任 bundle：`pki/out/trust/{old-only,new-only,both}.pem`

一键演示（自动复位并走完“首探→拦截→改信任→再探→补齐→换链→复核→回退→审计”）：

```bash
./demo/demo.sh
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
.venv/bin/python -I -m pytest tests -q                # 8 个单元/集成测试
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
| POST | `/api/reset` | 演练复位 |
| GET | `/api/audit?limit=` | 审计轨迹 |

web 目标自身的管理接口 `POST /admin/chain` 由 drill 以 `X-Drill-Token`
（环境变量 `DRILL_ADMIN_TOKEN`，默认 `drill-internal-token`）调用，不对外暴露文档。

## 9. 实现要点与设计取舍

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

## 10. 自测结果（摘要）

交付前在本仓库所在环境（Python 3.11.2、OpenSSL 3.0.22、无 Docker 守护进程）
用 `/tmp/drill-venv`（fastapi 0.165.0 / uvicorn 0.55.0 / cryptography 51.0.0）
跑通同一套服务代码：

- `pytest tests -q` → **8 passed**（PKI 产物、真实 loopback 握手矩阵、信任注册表、
  探测引擎+闸门闭环）。
- `tests/e2e_check.py` 对活栈 → **54/54 checks passed**，覆盖初始矩阵、两次拦截、
  改信任、全绿、换链、换后真实 TLS 签发者复核、旧 bundle 失锁、回退、自定义组
  在切换时拦截、审计与报告。
- `demo/demo.sh` → **29/29 assertions passed，exit 0**，实测矩阵：
  首探 current 失败 `['new-only']`、candidate 失败 `['old-only']`（code 20）；
  仅补 old-only 后 candidate 3/3、current 仍卡 new-only；两组都补后 6/6 全绿；
  换链后 canonical 签发者为 `Drill New Intermediate CA I2`；回退后旧根恢复 200。
- `docker-compose.yml` 经 YAML 解析与构建上下文/Dockerfile/bind 源/依赖交叉校验通过；
  所有 shell `bash -n`、Python `compileall` 通过。

完整命令与输出摘录见 **[docs/SELFTEST.md](docs/SELFTEST.md)**。

## 11. 余项与限制

1. **本环境没有 `docker` CLI / daemon**，因此 Compose 栈未在本机实际 `docker compose up`；
   已用完全相同的服务代码、依赖版本与启动入口（`python -m web.server` /
   `uvicorn drill.main:app`）做原生端到端验证。在有 Docker 的机器上请执行
   `docker compose up --build -d` 并重跑 `./demo/demo.sh` 做一次容器态复验
   （Compose 特有的服务名 `web` 已写入叶子 SAN，drill→web 管理调用与探测的
   主机名校验路径已按此设计）。
2. 控制面 API 无登录鉴权（仅有 drill→web 的共享令牌），且端口默认绑 loopback；
   若要在多机/ CI 中暴露，应加反向代理、认证与 TLS。
3. 演练 PKI 每次由 `pki-init`/生成器重新生成（新密钥）；`drill-state` 里只存根
   ID 选择而不存密钥，复位/重生成后语义一致，但历史探测报告中的指纹会对应旧 PKI。
4. 未做浏览器端演示与压测；探测为每组每链一次握手（线程池并发 ≤8），
   如需模拟大规模客户端可在 `/api/groups` 登记更多组或扩展批量探测。
5. 生产换根还涉及：新根分发与终端信任库更新、双链/双根过渡期、OCSP/CRL、
   证书有效期与密钥轮换、负载均衡器/TLS 终结点配置等；本演练聚焦“信任组核对 +
   闸门换链”这一值班决策环节。
