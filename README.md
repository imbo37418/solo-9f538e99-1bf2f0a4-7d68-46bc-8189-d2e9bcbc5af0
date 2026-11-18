# SHA-256 文件校验平台

基于 **Flask + SQLite + Redis Streams** 的制品校验网页与双 worker 服务，
并为校验通过的制品提供 **Ed25519 交付凭证（attestation）**。

## 功能

- 浏览器上传 **不超过 2 MiB** 的文件，并填写预期 SHA-256（64 位十六进制）。
- 页面分组展示：待校验/校验中（pending/processing）、校验通过（passed）、
  摘要不符（failed），并显示实际摘要、尝试次数、入队次数与错误信息。
- **只有 `passed` 的制品可以下载**；其它状态访问下载接口返回 403。
- 两个 worker 副本以同一消费组（`verifiers`）的不同 consumer 身份运行，
  共享分片、互为冗余。
- **passed 制品可一键签发 Ed25519 凭证**，离线部署方可凭公钥独立验签。

## Ed25519 交付凭证

发布工程师把已校验制品交给离线部署方时，除文件本身外还需要一份不依赖
本平台即可验真的凭证。对每个 `passed` 制品，网页可签发并下载一个 JSON
凭证（`POST /artifacts/<id>/attestation`，页面按钮“签发 Ed25519 凭证”），
其 `claim` 载明四项已确认事实：

| 字段 | 含义 |
| --- | --- |
| `artifact_id` | 制品 ID |
| `original_filename` | 原始文件名（经 `secure_filename` 清洗） |
| `size_bytes` | 字节数（签发时重新读取文件实测） |
| `sha256` | SHA-256（签发时重新计算并与已确认摘要核对） |

签名与编码规则（同时由 `GET /attestation/encoding-rules` 自描述提供）：

- 算法 **Ed25519**，签名固定 **64 字节**，以标准 base64 放入
  `signature.value`；
- 被签名内容是 `claim` 对象的**规范化 JSON**：UTF-8 编码、
  `json.dumps(claim, sort_keys=True, separators=(",", ":"), ensure_ascii=False)`；
- 公钥为 SubjectPublicKeyInfo PEM，内嵌在凭证中，并可通过
  `GET /attestation/key.pem` 单独下载。

### 签发安全与可靠性

1. **签发前重读原文件。** 每次签发请求都重新打开并完整读取存储文件，
   重新计算 SHA-256 并与数据库中已确认的 `actual_sha256` 核对：
   - 文件缺失 / 读取失败 → `409` 拒绝签发；
   - 内容变化（摘要不符）→ `409` 拒绝签发；
   - 待校验、校验中、失败制品 → `403`，不存在的制品 → `404`。
2. **并发重复签发得到同一份凭证。** 签名内容不含时间戳或随机数，同一制品
   的签名是确定性的；凭证登记在 `attestations` 表中以 `artifact_id` 为主键，
   `BEGIN IMMEDIATE` 事务保证并发请求只有一个插入者，其余请求读回同一行，
   所有响应字节完全一致。重复 `POST` 与 `GET .../attestation` 都返回同一份。
3. **重启后旧凭证仍可验证。** Ed25519 私钥在持久卷上只生成一次
   （`DATA_DIR/ed25519/signing.key`，权限 0600，临时文件 + fsync + 原子
   rename 落盘）；服务重启复用同一密钥，`key.pem` 字节保持不变。已有密钥
   损坏时启动报错而**不会静默重新生成**，避免让已签发凭证变成无法验证的
   孤儿。
4. **密钥初始化或凭证登记中断不留无法验证的凭证。** 签名完全在内存中
   完成，凭证以单个 SQLite 事务整体写入（claim 与签名均为 NOT NULL）；
   事务回滚则无任何残留行，重试会重新产生逐字节相同的确定性签名。

### 离线验签

仓库提供独立验签脚本 `scripts/verify_attestation.py`（仅依赖标准库与
`cryptography`，不需要访问本服务）：

```bash
# 只验签名（使用凭证内嵌公钥）
python scripts/verify_attestation.py attestation-<id>.json
# 同时核对交付文件的字节数与 SHA-256，并使用单独交付的公钥
python scripts/verify_attestation.py attestation-<id>.json \
    --artifact release.tar.gz --key attestation-public-key.pem
```

验签通过退出码为 0；篡改 claim、调换公钥或文件内容不符均失败并返回非零。

## 可靠性设计（与需求逐条对应）

1. **已受理上传不会丢失。** 文件落盘与 SQLite 中 `pending` 行的提交先于任何
   Redis 操作；web 进程内置 reconciler 线程，对所有未绑定 stream 消息的
   pending 行反复 `XADD`。入队失败（Redis 宕机）只记录带指数退避的失败计数，
   行保持 pending，恢复后自动派发；web 重启后从数据库继续。
2. **worker 失联可接续。** worker 仅在结论事务提交后才 `XACK`。被 kill -9 时
   消息留在消费组 PEL 中；另一个 worker 通过 `XAUTOCLAIM`（空闲超过
   `CLAIM_MIN_IDLE_MS`，默认 10s）接管。接管时用条件 UPDATE 认领，且只接受
   与当前行绑定消息 ID 一致的消息，避免旧消息误改新任务。
3. **重复处理不产生第二份结论、不改写已确认结果。** 所有状态迁移都是带
   `WHERE status = ?` 条件的事务 UPDATE：
   - `claim_for_processing` 只接受 `pending` 行；
   - `finalize_artifact` 只接受仍是本 worker 持有的 `processing` 行；
   - 终态（passed/failed）行对任何重复/接管消息都直接 ACK 丢弃，永不更新。
4. **读取失败 ≠ 摘要不符。** 哈希过程中的 `OSError`（文件缺失/权限/IO 错误）
   会让行退回 `pending` 并做指数退避重试（保留错误信息），ACK 旧消息后才解绑
   stream 绑定，保证同一作业任何时刻至多一条在途消息；只有成功读取且摘要不同
   才写 `failed`。
5. **重启保持状态与下载资格。** 结论存于 SQLite（WAL 模式，持久卷），
   Redis 开启 AOF。即使 Redis 数据丢失，reconciler 也会扫描卡在
   `processing` 且 PEL 中已无对应消息的行，重置为 pending 重新派发。
6. **下载资格只看数据库确认状态**，不依赖内存或队列状态。

## 目录结构

```
app/
  config.py       环境变量配置
  db.py           SQLite 模式与全部条件状态迁移（幂等核心）
  queue.py        Redis Streams：组、XADD、XREADGROUP、XAUTOCLAIM、XACK
  checksums.py    SHA-256 流式计算与格式校验
  attestation.py  Ed25519 密钥管理、确定性签名、凭证与编码规则
  reconciler.py   web 内线程：补发入队失败的任务 + 回收孤儿 processing 行
  worker.py       校验 worker 进程
  web.py          Flask 页面、上传、下载、凭证签发/下载（waitress 承载 WSGI）
  templates/      单页界面
scripts/
  verify_attestation.py  离线独立验签脚本（公钥 + 凭证 + 可选制品核对）
tests/
  e2e_test.py           端到端场景（上传/校验/下载/重启等）
  orphan_reap_test.py   Redis 数据丢失后的孤儿回收专项
  attestation_test.py   Ed25519 凭证全套场景（见下）
```

## docker compose 启动

```bash
docker compose up --build
# 打开 http://localhost:8000
```

服务组成：`redis`（AOF 持久化 + 健康检查）、`web`（8000 端口）、
`worker`（`deploy.replicas: 2`，即两个独立 consumer）。数据分别存于
`app-data` 与 `redis-data` 卷。

### 主要环境变量

| 变量 | 默认 | 说明 |
| --- | --- | --- |
| `MAX_CONTENT_LENGTH` | `2097152` | 上传上限（字节） |
| `CLAIM_MIN_IDLE_MS` | `10000` | XAUTOCLAIM 接管的空闲阈值 |
| `PROCESSING_STALE_SECONDS` | `120` | 多久的 processing 行参与孤儿扫描 |
| `DISPATCH_INTERVAL_SECONDS` | `2` | reconciler 轮询间隔 |
| `SIMULATE_READ_FAILURE` | 未设置 | 设为 `1` 时 worker 模拟文件读取失败（测试用） |
| `PRE_FINALIZE_DELAY_MS` | `0` | 结论写入前延时（测试 kill 窗口用） |
| `SIGNING_KEY_PATH` | `<DATA_DIR>/ed25519/signing.key` | Ed25519 签名私钥路径（持久卷，首次使用自动生成，权限 0600） |

## 本地（无 Docker）验证

仓库测试在本机直接运行编译版 redis-server 与多进程，覆盖与 compose 相同的
代码路径：

```bash
python3 -m venv --without-pip .venv        # 本机若缺 pip 先 bootstrap
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/python tests/e2e_test.py
.venv/bin/python tests/orphan_reap_test.py
.venv/bin/python tests/attestation_test.py
```

`tests/attestation_test.py` 的凭证场景（A1–A9，共 29 项断言）：

- A1 凭证 claim 含制品 ID、原文件名、字节数、SHA-256；签名恰为 64 字节
- A2 三种独立验签（内嵌公钥 / `key.pem` / `scripts/verify_attestation.py`），
  篡改 claim、调换公钥、制品内容不符均被拒绝
- A3 failed/pending 制品签发返回 403，未签发的 GET 返回 404，未知 ID 返回 404
- A4 文件缺失、内容变化、权限不可读均拒绝签发（409）；恢复后返回同一凭证
- A5 8 个并发签发请求全部 200、响应字节完全一致、登记只有一行
- A6 web/worker 重启后公钥字节不变，旧凭证仍可下载并用原公钥验证
- A7/A8 密钥原子初始化、损坏密钥拒绝静默重建、登记事务回滚无残留、
  确定性签名逐字节可复现
- A9 原上传、校验、下载流程回归

`tests/e2e_test.py` 的 14 项检查：

- T1 正常上传 → passed → 可下载且字节一致
- T2 Redis 宕机时上传仍被受理；行保持 pending 且记录入队失败；恢复后自动派发通过
- T3 摘要不符 → failed，下载 403，记录实际摘要与 mismatch 原因
- T4 超过 2 MiB 请求被拒且不留数据库行
- T5 读取失败只重试不判失败；恢复后重试通过
- T6 worker 在 ACK 前被 SIGKILL，另一 worker XAUTOCLAIM 接管且只产出一份结论
- T7 手工重投同一消息，已确认行零变化（updated_at 不变、无重复行）
- T8 web/worker/redis 全部重启后状态与下载资格保持
- T9 稳态下消费组 PEL 为空（无悬挂消息）

## 已知限制 / 遗留项

- 单机 SQLite，未做读写分离或多实例共享；容器化部署依赖共享卷，多 web 副本
  场景需改用 Postgres 等网络数据库。
- 消费组仅在 Redis 可用后由 reconciler/worker 幂等创建（`BUSYGROUP` 视为正常）。
- 无鉴权与用户隔离，适用于内网/演示场景；公网部署需加认证与传输加密。
- 读失败为无限重试（带退避上限 60s），没有死信队列与人工介入界面。
- 上传文件名经 `secure_filename` 清洗，制品内容原样保存、不做病毒扫描。
- 全平台使用一把长期 Ed25519 签名密钥，未实现密钥轮换/多密钥（`kid`）机制；
  更换部署密钥前需另行安排旧密钥的离线归档，否则历史凭证将无法用新公钥验证。
