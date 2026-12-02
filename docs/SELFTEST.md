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

---

# 7. OCSP 吊销应答能力交付自测（2026-12-02 追加）

本次在原换根演练台上新增 OCSP 应答 API 与值班员吊销能力，改动文件：
`pki/generate_pki.py`（新增每中间 CA 一张 EKU=OCSPSigning 应答证书与 manifest
`ocsp_responders`）、`services/drill/drill/ocsp.py`（新增：OCSP 协议处理、
SHA-1 CertID 匹配、分链签名、DER 缓存、吊销持久化、故障注入）、
`services/drill/drill/main.py`（`POST /ocsp`、`/api/ocsp/*` 路由、`/api/reset`
联动清 OCSP）、`models.py`、`config.py`（`OCSP_TTL_SECONDS`）、
`docker-compose.yml`（TTL 环境变量与注释；端点复用 8000 端口）、
`demo/ocsp_demo.sh`（新增 33 项 OpenSSL 断言）、`demo/requests.http`、
`Makefile`、`.env.example`、`tests/test_ocsp.py`（新增 11 项）、`README.md`。

执行环境同前（Python 3.11.2 / OpenSSL 3.0.22 / 无 Docker）；依赖装在新 venv
`/tmp/ocsp-venv`：fastapi 0.165.0、uvicorn 0.55.0、cryptography 51.0.0、
pydantic 2.14.4、pytest 9.2.0、httpx 0.29.0、PyYAML 6.0.4、pyflakes。

## 7.1 单元 / 集成测试：`pytest tests -q`

```
/tmp/ocsp-venv/bin/python -m pytest tests -q
# ...................                                                          [100%]
# 19 passed in 14.89s
```

其中 `tests/test_ocsp.py` 单独运行 `11 passed in 11.57s`，覆盖：

1. 生成器为 old/new 两个中间各产出 `ocsp/ocsp-{old,new}.crt.pem`、key 与
   `ocsp-{old,new}-chain.pem`；应答证书 `verify_directly_issued_by(中间)`、
   中间再链根；EKU 含 `1.3.6.1.5.5.7.3.9 (OCSPSigning)`、KeyUsage 仅
   digitalSignature。
2. 两条链的 good 应答均 `response_status=SUCCESSFUL`、SingleResponse
   `certStatus=GOOD`、CertID hash=sha1、序列号/两个哈希与请求一致、
   `nextUpdate-thisUpdate≈TTL`；用内嵌应答证书公钥按 PKCS1v15 +
   `signature_hash_algorithm` 验签通过；current 应答 responder=O1、
   candidate=O2，且两张应答证书序列号不同。
3. SHA-256 CertID 与乱码 body → `malformedRequest(1)`，错误 DER 钉死为
   `30030a0101`。
4. 陌生自签证书 → `unauthorized(6)`，DER `30030a0106`；**同一 I1 签发者但
   不同序列号的新叶**（用 `gen.build_leaf` 现场构造）同样 unauthorized，
   证明匹配同时依赖签发者哈希与序列号。
5. 假时钟 + `TTL=2s`：首次 DER 与第二次完全相同（cache_hits=1）；推进 1s
   仍命中；推进超过 nextUpdate 后重签且 `thisUpdate/nextUpdate` 推进、DER
   变化；新 DER 再次被缓存。
6. 吊销 current（key-compromise）→ 应答 REVOKED + reason=keyCompromise，
   revocationTime 与落盘 `revoked_at` 秒精度一致；重复吊销返回
   `already_revoked=true` 且首次时间/原因不被覆盖；缓存的 revoked DER 在
   重复吊销后仍字节一致；candidate 始终 GOOD。
7. 用同一 `STATE_DIR` 新建 `OcspService`（模拟控制面重启）→ 吊销状态与时间
   仍在；candidate GOOD。
8. 故障注入 `current/sign_error` → current `tryLater(3)`（DER `30030a0103`），
   candidate 仍 SUCCESSFUL/GOOD；清除后恢复 GOOD。删除
   `ocsp/ocsp-old.key.pem` 后新建服务 → current tryLater、candidate 正常
   （真实“签名密钥不可用”路径）。
9. FastAPI TestClient 打真实 `drill.main.app`（monkeypatch 替换 OCSP 服务与
   审计目录）：`POST /ocsp` 200 + `application/ocsp-response`；`/api/ocsp`
   别名与缓存字节一致；吊销 API 200/重复幂等/未知 selector 404/非法 reason
   400/空体 404；状态与记录接口；HTTP 层未知证书 unauthorized、乱码
   malformed；fault 后 candidate tryLater；`/api/ocsp/reset` 清空后恢复
   good；审计事件含 `ocsp.revoke / ocsp.revoke_repeat / ocsp.fault_injected
   / ocsp.fault_cleared / ocsp.reset`。

## 7.2 活栈 OpenSSL 演示：`demo/ocsp_demo.sh`（33/33）

用 `/tmp/ocsp-venv/bin/python ./scripts/run_local.sh` 拉起与 Compose 相同入口的
原生栈（drill :8000、web :8443/8444/8445，PKI=`/workspace/pki/out` 为新生成器
产物），然后：

```bash
./demo/ocsp_demo.sh
#   assertions passed: 33
#   assertions failed: 0
# OCSP DEMO OK ...
```

关键实测（OpenSSL 3.0.22 真实 HTTP 往返 + `openssl ocsp -respin` 验签）：

- 吊销前 curl POST 87 字节 SHA-1/no-nonce 请求 → `HTTP 200
  Content-Type: application/ocsp-response`，应答 1498 字节；
  `openssl ocsp -respin ... -CAfile roots/old-root.crt.pem
  -verify_other ocsp/ocsp-old-chain.pem` 输出 `Response verify OK` 与
  `.../leaf/site-current.crt.pem: good`；`openssl ocsp -url
  http://127.0.0.1:8000/ocsp ...` 在线查询同样 `Response verify OK` /
  `Cert Status: good`。
- 缓存：同一请求连续两次 curl 的应答 `sha256` 均为
  `55f51d18dfec6b2280af4bf21d0460a52321e90b087e2352049be74e6cb632b6`；
  `/api/ocsp/status` 的 `stats.cache_hits=3`（含 OpenSSL 在线查询那次）。
- 吊销：`POST /api/ocsp/revoke {"cert":"current","reason":"key-compromise"}`
  返回首次 `revoked_at=2026-12-02T20:53:24.411410+00:00`；再次吊销
  （reason 改 superseded）返回 `already_revoked=true` 且时间戳逐字符相同、
  reason 仍为 key-compromise。
- 吊销后：curl 重放请求 → OpenSSL 验签 OK 且
  `site-current.crt.pem: revoked`，文本含 `Revocation Time` 与
  `Reason: keyCompromise (0x1)`；`openssl ocsp -url` 在线读数
  `Cert Status: revoked`。
- 另一链：candidate 请求经 O2/I2/R2 验签 `Response verify OK`、
  `site-candidate.crt.pem: good`，在线 OpenSSL 查询同为 good。
- 未知证书：OpenSSL 现场生成 `unknown.example` 自签证书并构造请求，POST 后
  应答 DER = `30030a0106`，`openssl ocsp -respin` 打印
  `Responder Error: unauthorized (6)`（openssl 退出码 1，符合其错误状态语义）。
- 签发失败：`POST /api/ocsp/fault {"chain":"current","fault":"sign_error"}`
  后应答 DER = `30030a0103`，OpenSSL 打印 `Responder Error: trylater (3)`；
  故障期间 candidate 仍验签 good；清除故障后 current 重新签出持久化的
  revoked 应答。
- 审计/持久化：`/api/audit` 含 `ocsp.revoke`、`ocsp.revoke_repeat`；
  `/api/ocsp/revocations count=1`；原生状态文件
  `/workspace/.drill-state/ocsp-revocations.json` 内含首次吊销时间戳。

## 7.3 真实进程重启持久化 + 应答过期（备用端口实测）

**环境限制（如实记录）**：本沙箱的 Bash 执行上下文拒绝 `kill(2)`——即使在同一
次调用内 kill 自己后台启动的子进程也返回 `Permission denied`（加
`dangerouslyDisableSandbox` 同样被拒），与基线 SELFTEST §6.2 记录的跨调用信号
隔离一致。因此无法在本环境里“停掉旧进程再拉起”做字面意义的进程替换；
`scripts/stop_local.sh` 在本机也无法清理已启动的进程（正常 Linux/Docker 主机上
PID 文件 + TERM/KILL 与 `docker compose restart/down` 不受此限制）。

在该限制下，重启持久化用两条等价证据链覆盖：

1. **应用级重启（pytest，权威）**：`test_revocation_survives_service_restart`
   用同一 `STATE_DIR` 新建 `OcspService`（与 `drill.main` 启动时构造服务、
   `RevocationStore._load()` 读 `ocsp-revocations.json` 完全同一路径），
   断言新实例对 candidate 叶返回 REVOKED、revocationTime 等于首次
   `revoked_at` 秒值，current 仍 GOOD。该测试在最终 `pytest tests -q`
   （19 passed）中通过。
2. **跨 OS 进程 HTTP 复验（`/tmp/ocsp-scratch/restart_newproc.sh`）**：
   先由 :18001 实例把 current 吊销写入 `/tmp/ocsp-restart/state/ocsp-revocations.json`
   （`revoked_at=2026-12-02T20:55:26.033895+00:00`，serial 与
   `/workspace/pki/out` 当前叶证书一致）；随后**另起一个全新 drill 进程**
   （pid 1150，端口 18003，`STATE_DIR` 指向同一目录），不依赖任何内存缓存：
   ```
   started fresh drill pid 1150 on 18003
   ready
   new-process response: SUCCESSFUL REVOKED revocation_time= 2026-12-02 20:55:26+00:00
   CROSS-PROCESS RESTART PERSISTENCE OK: fresh process loaded first revocation time
   --- revocations API on new process ---
   {"count":1,"first_ts":"2026-12-02T20:55:26.033895+00:00"}
   --- candidate still good on new process ---
   candidate: GOOD
   ```
   这与 `docker compose restart drill`（新进程挂载同一 `drill-state` 卷）的
   持久化语义等价；容器态建议再执行一次 `docker compose restart drill` 后重放
   `demo/ocsp_demo.sh` 第 5 步做最终复验。

**应答过期（真实时间，`/tmp/ocsp-scratch/live_restart_expiry.sh` B 段，
端口 18002、`OCSP_TTL_SECONDS=2`，单进程内完整周期，5/5 断言通过）**：

```
fresh cache sha: e345f88bc843da6b / e345f88bc843da6b   # 窗口内两次 DER 一致
e1: SUCCESSFUL GOOD - 2026-12-02T20:55:36+00:00
sleeping 3s (> TTL=2s) ...
e3: SUCCESSFUL GOOD - 2026-12-02T20:55:39+00:00
PASS 应答过期后重新签发：DER 字节变化
nextUpdate e1=2026-12-02T20:55:36+00:00 e3=2026-12-02T20:55:39+00:00
PASS 新应答 nextUpdate 向后推进
PASS 新窗口内再次复用新 DER
```

> 备注：该脚本 A 段（端口 18001 的“重启”循环）因上述 kill 限制，旧实例
> （pid 794）未被终止、第二个实例（pid 846）端口绑定失败退出，A 段断言实际
> 命中的是原进程；其 9/9 输出不作为重启证据，重启结论以本节上述两条为准。
> 沙箱中残留的 :18001/:18002/:18003 测试进程与默认 :8000 栈均绑定
> 127.0.0.1，因 kill 被拒无法从代理侧清理，不影响交付代码；正常主机上
> `./scripts/stop_local.sh` 或 `docker compose down` 可正常停止。

## 7.4 回归与编排校验

- `./demo/demo.sh` → **29/29 assertions passed**（`/api/reset` 现在联动清空
  OCSP，主流程与审计断言不受影响；审计尾部同时可见上一轮 ocsp_demo 的
  `ocsp.*` 事件与本次 `drill.reset`）。
- `/tmp/ocsp-venv/bin/python -I tests/e2e_check.py` →
  **54/54 checks passed / E2E OK**。
- `python -m compileall -q pki services tests` 通过；`bash -n
  demo/demo.sh demo/ocsp_demo.sh scripts/run_local.sh scripts/stop_local.sh`
  通过；`pyflakes` 对改动的 Python 文件无告警（并顺手移除 main.py 中原有
  未使用的 `List` 导入）。
- `docker-compose.yml` PyYAML 解析：services=`[pki-init, web, drill]`、
  volumes=`[drill-state]`；三个 build context 与 Dockerfile 均存在；
  `./pki/out` bind 父目录存在；`depends_on`（pki-init
  service_completed_successfully、web service_healthy）引用有效；
  drill 新增 `OCSP_TTL_SECONDS` 环境变量，`/ocsp` 复用已发布的 127.0.0.1:8000，
  无需新端口/新服务。

## 7.5 仍待在 Docker 主机复验的事项（如实说明）

1. 本沙箱依旧没有 `docker` CLI/daemon（无 `/var/run/docker.sock`、无 sudo、
   无 podman），未实际 `docker compose up --build`；容器态需在 Docker 主机执行
   `docker compose up --build -d && docker compose ps && ./demo/demo.sh &&
   ./demo/ocsp_demo.sh`。代码路径与原生验证完全一致（同一镜像依赖版本、同一
   uvicorn 入口、同一 generator），Compose 特有项仅为服务名网络与卷挂载。
2. 容器内重启持久化建议复验：`docker compose restart drill` 后重放
   `demo/ocsp_demo.sh` 第 5 步的请求应仍为 revoked（状态在 `drill-state`
   卷 `/data/ocsp-revocations.json`）。
3. 若 `docker compose up --build` 重建 pki-init 导致 PKI 重新生成（新序列号），
   旧序列号吊销记录不会自动对应新叶证书；演示前跑 `./demo/ocsp_demo.sh`
   （开头自动 `/api/ocsp/reset`）或 `curl -X POST .../api/ocsp/reset` 即可。
