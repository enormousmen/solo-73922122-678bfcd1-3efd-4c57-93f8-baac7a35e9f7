# 交付前自测记录（SELFTEST）

- 日期：2026-12-02
- 工作区：`/workspace`（git 仓库，分支 `main`，交付物为未提交的新文件）
- 执行环境：Linux（内核 7.0.0 系）、Python 3.11.2、OpenSSL 3.0.22、curl 7.88.1、jq 可用
- Python 依赖（独立 venv `/tmp/drill-venv`，与 `services/*/requirements.txt` 锁定的直接版本一致）：
  fastapi 0.165.0、uvicorn 0.55.0（standard）、cryptography 51.0.0、pydantic 2.14.4、pytest 9.2.0、httpx 0.29.0、PyYAML 6.0.4
- **环境限制：本机没有 `docker` CLI 与 Docker daemon（`/var/run/docker.sock` 不存在，且无 sudo），
  因此 `docker compose up` 未在本机实际执行。** 作为等价验证，使用**同一份服务代码、同一组依赖版本、
  相同启动入口**（web：`python -m web.server`；drill：`uvicorn drill.main:app`）原生拉起整套栈，
  并用真实 TLS 握手完成全部端到端断言；Compose 文件另行做了 YAML 解析与构建上下文交叉校验。
  在有 Docker 的机器上应执行 `docker compose up --build -d && ./demo/demo.sh` 做容器态复验。

---

## 1. PKI 与热换链技术预验证（开发期）

先用 `pki/generate_pki.py` 生成测试 PKI，并写独立脚本验证两个关键假设：

1. 生成的两条链分别由旧/新中间 CA 签发，三个信任 bundle 证书数量正确；
2. 长驻 TLS 服务共享的 `ssl.SSLContext` 在运行中再次 `load_cert_chain` 后，
   **新握手**立即出示新链（uvicorn 0.55 需通过 `ssl_context_factory` 注入 context）。

实测输出（`/tmp/drill-scratch/swap_test.py`）：

```
[asyncio] before swap: subject_cn=site.local issuer_cn=Drill Old Intermediate CA I1 proto=TLSv1.3 cipher=TLS_AES_256_GCM_SHA384
[asyncio] after swap : subject_cn=site.local issuer_cn=Drill New Intermediate CA I2 proto=TLSv1.3 cipher=TLS_AES_256_GCM_SHA384
[uvicorn] before swap: subject_cn=site.local issuer_cn=Drill Old Intermediate CA I1 proto=TLSv1.3 cipher=TLS_AES_256_GCM_SHA384
[uvicorn] after swap : subject_cn=site.local issuer_cn=Drill New Intermediate CA I2 proto=TLSv1.3 cipher=TLS_AES_256_GCM_SHA384
[uvicorn] old-only on candidate blocked as expected: code=20 msg=unable to get local issuer certificate
```

结论：运行时热换链对原生 asyncio 与 uvicorn 路径均生效；旧根客户端打候选链得到
OpenSSL 校验码 20（`unable to get local issuer certificate`），与设计的失败矩阵一致。

## 2. 单元 / 集成测试：`pytest tests -q`

命令：

```bash
/tmp/drill-venv/bin/python -I -m pytest /workspace/tests -q
```

结果：

```
........                                                                 [100%]
8 passed in 2.78s
```

覆盖：

- `tests/test_pki.py`（2 项）：生成产物布局/manifest/SAN/CA 约束；用线程内真实 TLS
  服务器验证 4 组链×bundle 组合、code=20 失败、主机名不匹配失败。
- `tests/test_trust.py`（4 项）：三个内置组种子配置、信任根归一化/去重/持久化重载、
  登记开关、自定义组增删、内置组保护、损坏状态回退种子、reset。
- `tests/test_probe_engine.py`（2 项）：用 loopback TLS+HTTP 迷你服务器驱动真实
  `run_probe`，断言初始矩阵 `current=[new-only]`、`candidate=[old-only]`、
  成功项含 TLS/HTTP 证据与实际签发者观测、失败项 code=20 且观测到新中间 CA；
  三组全部改双根后闸门 `eligible=true`；空信任集合必失败。

## 3. 活栈端到端断言：`tests/e2e_check.py`（54/54）

### 3.1 首次原生栈（默认端口，`scripts/run_local.sh`）

```bash
PYTHON=/tmp/drill-venv/bin/python /workspace/scripts/run_local.sh
/tmp/drill-venv/bin/python -I /workspace/tests/e2e_check.py
# => exit=0
# == e2e summary: 54/54 checks passed
# E2E OK
```

54 项断言覆盖：复位、三组注册表、旧根 bundle 对现行站 200、新根 bundle 打现行链失败、
切换前 canonical 出示旧中间 I1、初始双链矩阵与错误原因、首次 switch 409 且 web 仍为
current、拦截不影响现行 HTTPS、old-only 改双根后候选链全绿而现行链仍卡 new-only、
二次 switch 409 且阻塞项为 current×new-only、new-only 补齐后 6/6 全绿、switch 200、
换链后 canonical 出示新中间 I2、双根/新根 bundle 200、旧 bundle 失锁、canonical 探测全绿、
rollback 后签发者回到 I1 且旧根 200、自定义组登记/取消登记/审计事件/报告历史、
**切换时新登记且只信旧根的组能再次阻断候选链**、清理与复位。

### 3.2 最终干净复验（全新 PKI + 全新状态目录 + 备用端口）

为排除多次运行残留状态，最后一次复验使用独立目录
`/tmp/drill-scratch/final/{pki,state}` 与端口 `18000/19443/19444/19445`，
以与 Compose 相同的环境变量语义启动 web 与 drill 后执行：

```bash
DRILL_BASE=http://127.0.0.1:18000 \
SITE_BASE=https://127.0.0.1:19443 \
TRUST_DIR=/tmp/drill-scratch/final/pki/trust \
  /tmp/drill-venv/bin/python -I /workspace/tests/e2e_check.py
# => e2e exit=0 ; == e2e summary: 54/54 checks passed ; E2E OK
```

服务启动日志确认三个监听口与控制面均干净启动：

```
[web.server] Target site starting: active=current listeners={'canonical': 19443, 'current-ref': 19445, 'candidate-ref': 19444} pki=/tmp/drill-scratch/final/pki
INFO:     Uvicorn running on https://127.0.0.1:19443 / 19445 / 19444
INFO:     Uvicorn running on http://127.0.0.1:18000
```

## 4. 演示脚本：`demo/demo.sh`（29/29 断言）

在最终干净栈上：

```bash
DRILL_BASE=http://127.0.0.1:18000 SITE_BASE=https://127.0.0.1:19443 \
TRUST_DIR=/tmp/drill-scratch/final/pki/trust bash /workspace/demo/demo.sh
# => demo exit=0 ; assertions passed: 29 ; assertions failed: 0 ; DEMO OK
```

脚本打印的真实探测矩阵（三次探测的演进）：

```
chain=current   total=3 passed=2 failed=1 failed_groups=['new-only']
    x new-only: [20] unable to get local issuer certificate
chain=candidate total=3 passed=2 failed=1 failed_groups=['old-only']
    x old-only: [20] unable to get local issuer certificate
gate.eligible = False
（old-only 组改为双根后）
chain=current   total=3 passed=2 failed=1 failed_groups=['new-only']
chain=candidate total=3 passed=3 failed=0 failed_groups=[]
gate.eligible = False
（new-only 组也改为双根后）
chain=current   total=3 passed=3 failed=0 failed_groups=[]
chain=candidate total=3 passed=3 failed=0 failed_groups=[]
gate.eligible = True
（换链后探测 canonical）
chain=canonical total=3 passed=3 failed=0 failed_groups=[]
```

演示中的关键真实 TLS 复核（curl + 生成的 bundle）：

- 换链后 `curl --cacert .../trust/both.pem https://127.0.0.1:19443/` 返回
  `"active_chain":"candidate"` 且 `leaf_issuer=...CN=Drill New Intermediate CA I2`，HTTP 200；
- `new-only.pem` 访问正式入口 200；初始 `old-only.pem` 访问正式入口证书校验失败（HTTP 000），
  直观演示“未补齐的旧根客户端在切换后断连”；
- `POST /api/rollback` 后 `old-only.pem` 再次 200，canonical 签发者回到 I1；
- 审计轨迹包含 `drill.reset / trust.updated / cutover.blocked / cutover.applied /
  rollback.applied / group.registered` 等事件。

## 5. 静态与编排校验

```bash
bash -n demo/demo.sh scripts/run_local.sh scripts/stop_local.sh   # shell syntax OK
python -m compileall -q pki services tests                       # python compile OK
```

`docker-compose.yml` 经 PyYAML 解析并做交叉校验（服务 `pki-init/web/drill`、
卷 `drill-state`；三个 build context 与 Dockerfile 存在；`./pki/out` bind 源路径
父目录存在；`depends_on` 引用均存在；令牌默认值齐备）：

```
compose project: root-rotation-drill services: ['drill', 'pki-init', 'web'] volumes: ['drill-state']
compose cross-check OK: contexts, dockerfiles, bind sources, deps all resolve
```

## 6. 已知复验缺口（如实说明）

1. 本沙箱无 Docker CLI/daemon 且无 root，**未执行 `docker compose up --build`**；
   Compose 特有的服务名网络（`web`、`drill`）未在容器网络内实测。已通过把
   `web` 写入全部叶子 SAN（DNS）、drill→web 管理调用使用双根 cadata 与
   主机名校验、以及与 Compose 一致的环境变量/端口语义来覆盖该路径；
   交付后应在 Docker 主机执行：
   ```bash
   docker compose up --build -d
   docker compose ps
   ./demo/demo.sh
   ```
2. 沙箱 Bash 调用间存在进程信号隔离：首次 `scripts/run_local.sh` 拉起的默认端口
   服务在后续清理时无法被 `stop_local.sh`/`kill` 信号化（同 uid 仍 EPERM），
   曾导致一次“复用默认端口 + 重新生成 PKI”的复验打到旧进程而出现假性 code 20；
   改用全新目录与备用端口后 54/54 + 29/29 全绿，确认产品代码无问题。
   在正常 Linux 主机上 `scripts/stop_local.sh` 的 PID 文件 + TERM/KILL 逻辑可正常工作。
3. 测试未覆盖浏览器 UI（本交付无前端，仅 FastAPI 自动文档 `/docs` 与脚本/HTTP 文件）
   与大规模并发；探测并发上限 8，逻辑为线程池同步握手。
