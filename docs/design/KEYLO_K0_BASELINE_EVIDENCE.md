# K0 基线证据与 K1.1 依赖复核（部分验收）

记录日期：2026-12-15（北京时间）。仅为隔离研发证据，不代表 K0 或 K1.1 退出，不授权生产操作。

> **历史执行器说明**：本文保留历史证据、结果和方法说明。文中 `scripts/check_k0_*.py` 及其专用 GitHub Actions 工作流已经移除，不再是当前可执行入口。当前 K0/K1 验收只使用 Rust 单元测试、Rust API mock 和真实 PostgreSQL 集成测试；本文中的 Python 命令仅用于解释历史结果。

## 1. 固定版本与源码清单

- Keylo：`55b7ea758d1892a84533fc4485d16e11a7ebec2f`，运行时代码上一次独立 [main CI 49194749492](https://github.com/bruceblink/Keylo/actions/runs/49194749492) 四项通过；之后仅文档变化。本轮在精确 main 构建 Rust 1.100.1 的锁定依赖 Release 二进制，格式检查通过。
- Keystone Phoenix：`284fed58a37ebfcc8a01feeedb83b5e56bf11945`，冻结说明已在 main；[PR #60](https://github.com/bruceblink/keystone-phoenix/pull/60) 是在用 ForgeLab 会话续期与注销并发测试，属于可单独评估的迁移兼容证据，不代表允许合并或发布。未修改 Keystone。
- Keystone Native：`35888288540031fa3dfac2b3f4099878da6f271f`；Keystone Admin Web：`20441fed1e3082d73ac0645461c2f46b6c0b20f3`；ForgeLab：`3d1203b420afdaa49c9d8eb428fcf60439b09cf8`。均实际检出并检查认证相关源码/文档，不等于完整消费者清单或契约验收。

Keylo 精确基线有 297 个跟踪文件，git grep（文本文件，Redis 及安全状态方法名称）匹配 53 个路径，src/state.rs 之外共 27 个直接安全状态调用点。迁移责任见 [K1.1 安全状态说明](KEYLO_K1_SECURITY_STATE_CONTRACT.md)。扩大关键词后的 60 个匹配路径已逐项分配责任，见 [Redis 依赖与固定向量证据清单](https://github.com/bruceblink/Keylo/blob/17b2c82a3b6d65f85374f020ed32e21a8c5bf6bd/docs/design/KEYLO_K1_REDIS_EVIDENCE_MATRIX.md)；动态调用与外部配置消费者仍需核查。前端 web/src 未命中 Redis/readiness 关键词，web/tests 有 readiness 消费；不能据此断言 UI 无间接依赖。

Keylo 在新建 PostgreSQL 17.12 测试库实际执行 46 项 SQLx 迁移并读取 public 表名，见[原始聚合结果](fixtures/K0_RUNTIME_BASELINE_20261214.json)。Keystone Phoenix 有 57 个 Ecto 迁移源码文件（58 个跟踪文件含 .formatter.exs）；已在独立 PostgreSQL 17.12 新库真实执行 57 项 Ecto 迁移、核对 39 张表及约束/索引（见[真实 catalog 清单](KEYLO_K0_CONSUMER_SCHEMA_INVENTORY.md)）。生产 schema、行数、账号冲突与凭据迁移数据未读取。

### Rust 迁移记录与核心表目录复核（2026-12-18）

新增 Rust 集成测试 [`tests/k0_schema_baseline.rs`](../../tests/k0_schema_baseline.rs)。测试连接隔离 PostgreSQL 17 fixture，执行当前 SQLx 迁移后读取 `_sqlx_migrations` 和 `information_schema`，确认 56 项当前迁移全部成功、迁移摘要与编译时集合一致、没有失败记录，并确认 `users`、`principals`、`organizations`、`security_rate_buckets`、`security_login_states` 和 `oauth_authorization_transactions` 存在。真实 PostgreSQL 17 fixture 结果为 1/1 通过，当前 public schema 有 54 张普通表。

该 Rust 结果只证明当前源码在隔离测试库中的迁移记录和核心表目录。生产 schema、实际部署角色、生产客户与外部消费者、HTTP 端到端时限、性能阈值和生产数据迁移仍未验证，不关闭 K0 的其余未完成项。

## 2. 消费者初步契约

- ForgeLab：现用 Keystone 的会话桥接、续期、注销和 `/api/v1/forgelab/access`。证据：该版本的 docs/auth.md、web/src/auth.ts、web/src/keystone-bridge.ts、web/tests/browser/keystone-auth.spec.mjs；迁移责任 K11，保持当前入口。
- Keystone Admin Web：src/shared/api/client.test.ts、src/shared/state/session.test.ts 以及错误码目录。需要保留 API 前缀、会话、错误码、认证强度、菜单与字段授权的可观察契约，K4–K7、K11 分阶段对照。
- Keystone Native：独立 Quarkus Native 后端而非 Phoenix 客户端，配套 Keystone Admin Web；README.md、docs/02-auth-authorization-parity-architecture.md、docs/03-business-error-code-catalog.md。仅用于接口、安全和数据范围对照，不纳入本次冻结授权。
- Keylo 自身：保留已发布 JWT、OIDC、服务凭据及内省契约；特别是旧用户内省接口在限流拒绝时返回 HTTP 200/active=false，不是通用 HTTP 429。目标存储错误必须有独立结果类型，但内省 HTTP 契约更改需要客户端评审。
- 未登记的外部应用和真实部署记录未知；不能据源码推断它们不存在。

补充静态复核：[消费者、数据库与历史安全缺口清单](KEYLO_K0_CONSUMER_SCHEMA_INVENTORY.md)。已逐项归类 45 张实际 Keylo public 表和 38 个 Keystone 静态创建名称；发现 setup UI 的 Redis 间接依赖，明确 Native 的并行后端身份及已识别消费者的迁移责任，历史安全缺口不按合并状态自动关闭。已补 Keylo 真实 public catalog：352 列、144 约束、159 索引、0 RLS policy；已补 Keystone 真实 public catalog：39 表、385 列、93 约束、123 索引、0 RLS policy；角色权限行为、外部部署和客户仍待核查。

依赖顺序：K0 证据/兼容边界 → K1.1 权威状态契约 → K1.2 限流与锁定 → K1.3 OAuth → K1.4 配置及缓存 → K1.5 双实例与移除 Redis → K2 集群 IAM → K3 租户 → K4/K5 授权 → K6/K7 管理 → K8/K9 任务与 SaaS → K10 发行验收 → K11 消费者迁移及退役。旧 R15 跨账户/用途未覆盖、Redis 命令级故障、R16 历史凭据处置与 R16-C 会话、外部 TLS/SMTP、生产备份恢复仍按旧计划保留；分别由 K1、K2、K10 及对应领域重新复核，不宣称已关闭。

## 3. 已执行的初始性能测量

独立 Sprite，Ubuntu 26.04.1 x86_64，8 个可见 CPU、约 16 GB RAM（共享虚拟环境，不保证独占资源）。Docker 29.1.3、PostgreSQL 17.12、Redis 8.6.2；数据库和 Redis 为新建独立容器、仅绑定本机回环地址。Keylo 为上述 Release 二进制，production 模式、显式密钥和密文凭据、数据库池 10、默认限流参数；仅测试使用内部 HTTP，未模拟生产 TLS/反向代理。SMTP 禁用、setup wizard 禁用并显式种入合成管理凭据、HTTP body 日志禁用。未修改运行代码或真实生产数据。

预热 8 次有效登录、4 次 readiness、4 次 JWKS 请求。3 轮各 100 次请求，并发 4；每轮 20 次合成账号有效密码登录、20 次未知账号错误登录、30 次 readiness、30 次 JWKS，固定随机种子 20261214/15/16。每请求新 HTTP 连接、nearest-rank 百分位。各轮 80 次 200、20 次 401，共 300/300 符合预期。重复使用同一隔离数据库，非独立冷启动实验。

| 轮次 | req/s | p50 ms | p95 ms | p99 ms | Keylo CPU 秒 | 进程峰值 RSS KiB |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 62.496 | 1.174 | 313.459 | 321.044 | 5.98 | 18396 |
| 2 | 61.043 | 1.218 | 313.723 | 326.678 | 6.04 | 18680 |
| 3 | 63.526 | 1.501 | 304.354 | 310.96 | 5.95 | 18840 |

验证真实 Redis 锁定阈值 5、错误计数值拒绝和恢复、停止 Redis 后 HTTP 429 且无凭据、重新启动后恢复；故障请求 2.861 ms。原始结果包含各端点分位数和 PostgreSQL 统计差值（异步统计存在跨轮归属误差，不能当作精确单轮写入量）。测试结束复核本次容器遗留为 0。首次测试因容器内 exec 的 namespace 权限失败，改由宿主测试客户端访问隔离容器，未放宽应用安全规则。最后一次工具命令返回非零退出标记，虽已输出结果且原始 JSON 和容器清理状态已回读，仍不能将整个执行器记为无条件通过。

该数据是初始短时负载证据，并非最终性能门禁。尚缺连接池等待、数据库锁等待分布、受控资源/重复实验、完整故障拒绝率及统一可复跑执行器；须补齐后再冻结目标阈值。不以三轮短时实验推断生产容量。

## 4. 可复跑执行器与第二次隔离验收

新增 K0 运行基线执行器（历史脚本 `check_k0_runtime_baseline.py` 已删除）。该工具仅针对现行 PostgreSQL + Redis 运行时的隔离基线，不接收外部服务地址或真实凭据。要求 Linux、固定 Rust 工具链、本地 Docker 及独立测试资源；构建指定的干净源码 SHA。使用随机回环端口、随机 fixture 标记、临时合成凭据、固定镜像 digest、CPU affinity、退出时按标签清理并确认无遗留容器。证据仅在成功清理后以不可覆盖的方式发布；不写入令牌或凭据。真实性能实验在独立环境手工执行，不能用 CI 模拟代替。

在独立 Linux 验收环境准备如下依赖：

```bash
python3 -m venv .baseline-venv
.baseline-venv/bin/python -m pip install 'psycopg[binary]==3.3.10' 'redis==8.2.1' 'cryptography==51.0.1'
docker pull postgres@sha256:69bacad2d537e24ac7f3e54cf875c3f0c2e8a985a40db3f63d27ab777748cd67
docker pull redis@sha256:c5e375abb885e6b2021c0377879e4890bf76f9065b8922ffc113f2b226b9fc17
git worktree add --detach /tmp/keylo-k0-source 55b7ea758d1892a84533fc4485d16e11a7ebec2f
.baseline-venv/bin/python scripts/check_k0_runtime_baseline.py \
  --source /tmp/keylo-k0-source \
  --expected-sha 55b7ea758d1892a84533fc4485d16e11a7ebec2f \
  --output /tmp/keylo-k0-result.json \
  --confirm-disposable-local-docker
```

需要 sudo 的专用环境可在上述命令中追加 `--docker-sudo`（非交互式）。不得在生产宿主机或连接远程 Docker 的环境运行；输出目标必须不存在。

本次精确执行器 SHA-256 为 `35be1021b90420e75847ed5528dcbeb45f1674042f9f3b9675f241adb03bb427`，运行二进制 SHA-256 与初始基线一致；最终命令退出码 0。真实 PostgreSQL 17.12、Redis 8.6.2；Keylo 与两个依赖容器均限制在 CPU 0–3（共享 CPU，不保证独占）；四个并发 HTTP 请求、数据库池 10、3 轮固定种子，每轮 100 个请求。原始聚合证据见 [可复跑结果](fixtures/K0_RUNTIME_BASELINE_REPRODUCIBLE.json)。

| 轮次 | req/s | p50 ms | p95 ms | p99 ms | 锁等待正样本/总样本 |
| --- | ---: | ---: | ---: | ---: | ---: |
| 1 | 53.101 | 1.268 | 329.461 | 379.335 | 0/51 |
| 2 | 54.433 | 1.708 | 331.748 | 366.266 | 0/50 |
| 3 | 22.058 | 1.946 | 406.759 | 2818.678 | 49/136 |

300/300 请求响应符合预期；5/5 Redis 停机请求返回 429 且无 access token，恢复后认证请求重新到达原路径；错误计数拒绝及恢复、阈值锁定、46 项数据库迁移均验证。通过 `pg_blocking_pids` 实际确认 users 表锁阻塞一条 HTTP 登录请求，释放后该请求返回 401；总请求耗时 15.633 ms，检测至响应的上界 4.349 ms。两项均不是数据库锁等待时长的精确分位数。验收后本次容器遗留为 0。

第三轮观测到真实锁等待样本及吞吐下降，不删除样本、不假定唯一原因。PostgreSQL 计数差值包含采样连接和异步统计误差；当前实验不能支撑性能优化目标阈值冻结。仍需实际 SQLx 连接池获取时间分布、真实数据库锁持续时间分布、受控重复实验与剩余安全向量证据。第一轮执行器原型及本次精确执行器均实际运行，但只有本节链接的结果对应已提交脚本。

## 5. 独立性能研究证据复核

2026-12-15（北京时间），复核独立研究环境 `keylo-k0-perf-research-20261215` 中四份已完成 JSON（原始路径 `/tmp/keylo-perf-research`）。原始记录 SHA-256、镜像 digest、运行时版本、隔离源码 SHA/tree、实验设置、逐端点统计和清理结果见 [独立研究聚合证据](fixtures/K0_INDEPENDENT_RESEARCH_SUMMARY.json)。仅提交允许的聚合字段，不复制原始进程标识、请求标识、SQL 或凭据。

不修改运行代码的一组重复实验使用精确原基线 `55b7ea758d1892a84533fc4485d16e11a7ebec2f` 和历史执行器。三轮各 100 请求，吞吐 54.534/56.756/52.645 req/s，整体 p99 383.396/365.893/365.011 ms，锁等待正采样 0/46、0/46、0/48。未复现此前第三轮 22.058 req/s、p99 2818.678 ms 的异常；不得据此认定异常已修复。

观测构建为本地实验提交 `db36979c2a6666ddd849053b7642d543cf9508c6`，父提交为上述原基线，tree 为 `abe251892b43eab1909aecd7e1e38716d6620936`。原始观测补丁与实际 commit diff 字节一致，执行器补丁与原始/研究执行器差异字节一致；两份独立研究补丁在用户文件中保留。Rust 1.100.1、PostgreSQL 17.12、Redis 8.6.2；三个观测配置均为并发 4、固定相同种子 20261216，每个配置仅一轮 100 请求。客户端绑 CPU 6–7；应用 CPU 0–3；shared 配置后端同 CPU，split 后端 CPU 4–5。持久采样连接，观测开销不可忽略，独立实验环境与前一次运行不等同于独占主机。

| 配置 | 整体 req/s / p99 ms | SQLx 成功 acquire 样本 / p50 / p95 / p99 / max ms | 受控锁实际等待 ms |
| --- | --- | --- | ---: |
| shared，池 10 | 59.897 / 325.890 | 190 / 0.094 / 0.299 / 4.367 / 7.216 | 259.460 |
| shared，池 1 | 58.507 / 344.152 | 190 / 0.106 / 2.235 / 3.070 / 19.516 | 257.727 |
| split，池 10 | 59.193 / 323.827 | 190 / 0.108 / 0.353 / 4.164 / 6.487 | 256.485 |

窗口统计按实际客户端起止时间过滤 SQLx 的 `acquired_after_secs` 事件，转为毫秒；nearest-rank 百分位。三个观测配置各 190 次成功获取（其中各 160 次带登录请求上下文）；不是 190 个 HTTP 请求，也不是单纯信号量等待时长。只量到成功获取，未覆盖获取超时、取消。每个配置各捕获一条实际 PostgreSQL `acquired` 日志（`log_lock_waits=on`，`deadlock_timeout=20ms`），另外各有一条 `still waiting` 事件，不能重复计数。已核实这些日志发生在自然负载结束后，分别对应单次 250 ms 受控阻塞，均不是自然负载锁等待分布。三次自然窗口无锁正采样（0/77、0/80、0/80），小于日志阈值或采样间隔的锁等待仍未知。没有依据把 0 次观测解释为不存在锁等待。

各配置 20 次 bcrypt 校验 p50 为 292.171/291.134/294.451 ms，说明这几轮正常登录耗时以密码验证为重要组成，但不是此前长尾异常的唯一因果解释。池大小 1 与池 10 的单轮差异不足以确定池容量瓶颈或阈值。研究记录合计 600/600 HTTP 响应符合预期（480 次 200、120 次 401），四组各 5/5 Redis 停机拒绝并恢复，均确认 fixture 清理。旧未修改执行器的 `release_to_response_ms_upper_bound` 实际从检测时刻开始，保留历史字段但不将其当作精确释放后时长。

本节补齐独立观测所得成功 acquire 分布及受控锁时长的实际证据。仍需同一固定配置受控重复、多次自然负载记录、观测开销与长尾归因复核，以及经维护者评审的性能门禁；不得以三次不同配置的单轮实验作为生产 SLO。实验源码补丁不合入实际运行模块。生产数据、真实消费者和完整固定向量验收仍不在本次证据范围。

## 6. 同配置重复观测执行器（真实运行验收）

在第 5 节独立研究的基础上，收入可复跑的隔离观测执行器。它按固定配置（共享 CPU 0–3、并发 4、数据库池 10、三个固定种子各 100 请求）分别统计自然窗口；不把不同池大小或 CPU 配置的单轮结果混为重复样本。使用 SQLx 成功获取事件与 PostgreSQL 完成锁等待日志计算 nearest-rank 分位数。自然窗口与 100/250/500 ms 受控阻塞分别统计。以实际 `pg_blocking_pids` 确认阻塞关系，内部按被阻塞会话匹配完成日志；不输出原始日志、进程标识、SQL、凭据或令牌。小于 20 ms 的锁等待、未成功获取及取消、单纯信号量等待仍未覆盖。

观测源码只在独立 worktree 应用 [固定补丁](../../scripts/k0_sqlx_acquire_observation.patch)，不把日志开关或新依赖合入生产运行源码。执行器严格验证单父提交与补丁一致，构建前后验证完整源码 SHA 和干净工作树。沿用第 4 节固定依赖、镜像与专用 Docker 约束，以下命令从包含新版执行器的仓库目录运行：

```bash
base=43b96131ae185ec8b3124c9529afe6575217e568
src=/tmp/keylo-k0-focused-source
patch="$(pwd)/scripts/k0_sqlx_acquire_observation.patch"
git worktree add --detach "$src" "$base"
git -C "$src" apply --check --unidiff-zero "$patch"
git -C "$src" apply --unidiff-zero "$patch"
git -C "$src" add Cargo.toml Cargo.lock src/db/mod.rs
git -C "$src" commit -m "research: isolate K0 acquisition observation"
observation_sha="$(git -C "$src" rev-parse HEAD)"
.baseline-venv/bin/python scripts/check_k0_runtime_baseline.py \
  --source "$src" --expected-sha "$observation_sha" \
  --observe-acquire-locks --observation-base-sha "$base" \
  --output /tmp/keylo-k0-focused-result.json \
  --confirm-disposable-local-docker
```

预期观测源码 tree 为 `5238eb8f78085bc15239ea4db9e3474cbba9dd25`，补丁 SHA-256 为 `4c856ed9b416d0aa9c7212a9a08392eba9520f69f2dcb3c7efcad47d034fdecf`。复跑 commit SHA 因作者、时间而异，以实际完整 SHA 为准。不允许无观测成功获取样本或未确认受控锁时长的结果发布。旧模式仍可按第 4 节执行；修正受控锁探针的释放至响应与检测至响应字段语义。新增 5 项无 Docker 单元测试（总计 15 项），已通过；候选 head 的 [四项 CI 49427193264](https://github.com/bruceblink/Keylo/actions/runs/49427193264) 全部通过。实际新执行器验收见下节，不将第 5 节的独立研究当作本执行器自身运行证明。

## 7. 同配置重复观测实际结果

2026-12-15（北京时间）在独立 Sprite 实际构建以上精准隔离源码 `af9ce86bf85d0936ca751aa1fc5603886ab32501`。Release 构建退出 0，源 tree 与固定补丁一致；执行器 SHA-256 `93b0640c2a290cdae48cf3d9c2afb9619c61ee71db3a32ce41621741413220c1`，二进制 SHA-256 `7beca8e69623fa9e18b3fc0472037c13e7ac531574aa246721e0235cab899fbf`。两次运行的源码、二进制、镜像、工具链及各配置字段完全一致。Rust 1.100.1，PostgreSQL 17.12，Redis 8.6.2；固定池 10、四并发、CPU 0–3，共享资源不保证独占。每次新建独立 fixture，同一次三轮共享数据库。两次执行器退出码均 0，清理确认且复查无 Keylo K0 容器遗留。

完整聚合证据（原执行器输出原字节，不复制原始日志、SQL、进程标识或凭据）：

- [首次运行](fixtures/K0_FOCUSED_OBSERVATION.json)，SHA-256 `a5f5beebb35ef7ebfef3a90991664f8fb552602ac426fd9c81e75ed6646498f4`。后台任务启动，验收过程中通过前台命令维持环境活跃，命令调用间可能发生环境暂停或调度干扰。
- [连续前台运行](fixtures/K0_FOCUSED_OBSERVATION_AWAKE.json)，SHA-256 `523db4ac232fd2d1d207ac538cd643835b06e9bc1ae882cb2e8ac3de15bc3f49`。单次前台执行持续持有连接，减少环境空闲暂停机会；未取得 VM 调度/暂停事件的直接证据。

| 配置及轮次 | req/s | 整体 p99 ms | SQLx acquire p95 / p99 / max ms | 自然锁正采样 |
| --- | ---: | ---: | --- | --- |
| 首次 1 | 55.857 | 383.142 | 2.881 / 5.250 / 8.982 | 0/44 |
| 首次 2 | 56.629 | 350.362 | 2.993 / 6.068 / 9.045 | 0/48 |
| 首次 3 | 8.802 | 9795.929 | 2.568 / 4.471 / 5.607 | 0/52 |
| 前台 1 | 55.445 | 378.524 | 3.455 / 5.759 / 6.809 | 0/46 |
| 前台 2 | 56.318 | 350.939 | 3.598 / 5.799 / 6.170 | 0/45 |
| 前台 3 | 56.691 | 350.392 | 3.240 / 5.455 / 6.114 | 0/47 |

六轮均各 190 个成功 acquire 事件（共 1140 个自然窗口样本）；自然窗口没有捕获达到 20 ms 日志阈值的已完成 PostgreSQL 锁等待，也无 still-waiting 事件。两组 100/250/500 ms 受控 hold 对应的 PostgreSQL 实际完成等待分别为 112.183/258.409/508.874 ms 与 107.401/258.376/507.540 ms。每次验证一条实际 blocker/被阻塞会话关联和一个完成事件，另有 still-waiting 提示，不计为第二个完成样本。6/6 probe 返回预期 401。

两次自然负载共 600/600 HTTP 状态符合预期（480 次 200、120 次 401），Redis 停机 10/10 请求拒绝且不返回 token，错误计数拒绝及恢复、阈值锁定、Redis 恢复、46 项迁移均通过。Redis 停机请求最大耗时分别 1069.391 ms 与 221.059 ms，不能抹去较慢运行。

首次第三轮长尾显著，慢的成功登录和未知账号请求均有异常；当轮 Keylo CPU 5.91 秒，与其他轮接近，成功 acquire 分位数不升高且无长锁日志。连续前台复跑同种子未复现，支持将环境暂停/调度作为待检验干扰因素，但没有直接 VM 调度证据，不能据此认定根因或排除 SQLx 失败/取消、网络、短锁及其他未观测路径。完整保留首次异常，不能使用仅正常轮的分布冻结生产性能阈值。失败/取消获取及 semaphore-only wait、低于阈值或未完成的锁等待、准确请求归因和独占资源仍缺；下一步需针对失败/取消及环境时间源/调度进行受控验证，而不是直接优化运行时。

## 8. 受控 SQLx 连接池获取失败与取消

在冻结的 Keylo 基线 `55b7ea758d1892a84533fc4485d16e11a7ebec2f` 上，仅添加独立 Rust 示例，未修改 HTTP 运行时或生产配置。隔离源码提交 `3bcd19f11f1c1a6045a66136e695d1c75f460904`，tree `0e6c38586ff81805d7e75d427bb010353fbea44a`。已通过 locked release build，Rust 1.100.1、SQLx 0.9.1、PostgreSQL 17.12。冻结基线保留历史 Cargo.lock，不恢复或撤销主线后续依赖安全修复。

实际结果：[K0_SQLX_POOL_FAILURE_PROBE.json](fixtures/K0_SQLX_POOL_FAILURE_PROBE.json)，SHA-256 `7f4b3ff9b08000e5074618b6c654a5ebc580cec69dbeea6fc883db53fa02d462`。五轮均在真实 PostgreSQL 上使用独立、最大连接数为 1 的 SQLx 连接池：

- 5/5 在唯一连接被占用时得到 `PoolTimedOut`，实际耗时 500.659–501.764 ms（配置 500 ms）。
- 5/5 在确认获取 future 首次返回 Pending 后取消任务，取消至确认的整体观测从首次 Pending 算起为 51.230–51.489 ms（有意等待至少 50 ms）。这是 pool 饱和场景的等待期取消，不是精确的信号量等待计量。
- 10/10 超时或取消后归还原连接，再次获取且 `SELECT 1` 成功；5/5 关闭池后获取返回 `PoolClosed`。
- 执行器退出 0、fixture 清理确认，工作树保持干净。原始结果含源码、执行器、示例、Cargo.lock 和二进制摘要。

复跑时从本仓库创建冻结基线的独立 worktree，将 [Rust 示例](../../scripts/k0_sqlx_pool_failure_probe.rs) 原样复制至该 worktree 的 `examples/k0_sqlx_pool_failure_probe.rs`，只提交该文件。将这个新提交的完整 SHA 传给执行器；它将检查源码/单一父提交、唯一差异、示例字节以及编译前后工作树。使用与基线一致的 Rust 工具链、Python/psycopg、本机 Docker 和执行器规定的固定 PostgreSQL 镜像。示例命令（从本候选仓库执行，输出路径须不存在）：

```bash
base=55b7ea758d1892a84533fc4485d16e11a7ebec2f
git worktree add --detach ../k0-pool-failure "$base"
cp scripts/k0_sqlx_pool_failure_probe.rs ../k0-pool-failure/examples/k0_sqlx_pool_failure_probe.rs
git -C ../k0-pool-failure add examples/k0_sqlx_pool_failure_probe.rs
git -C ../k0-pool-failure commit -m "test: isolate K0 SQLx pool failure probe"
source_sha=$(git -C ../k0-pool-failure rev-parse HEAD)
python3 scripts/check_k0_sqlx_pool_failure.py \
  --source ../k0-pool-failure --expected-sha "$source_sha" --base-sha "$base" \
  --confirm-disposable-local-docker --output ../k0-pool-failure-result.json
```

必要时添加 `--docker-sudo` 或 `--target-dir` 复用编译缓存。独立探针不验证 HTTP 拒绝路径、获取 permit 后的取消、连接建立时断网、生产池配置、精确信号量等待或自然负载异常归因。此结果不定义新的生产超时或性能门禁。

## 9. HTTP 运行时连接池故障验收

执行器新增 `--http-pool-failure` 独立模式，使用冻结基线的原始 Keylo HTTP 运行时、专用本地 PostgreSQL 和 Redis，显式设置单连接池。两轮均通过外部事务锁住 users 表，确认唯一应用连接被该事务阻塞。随后检查 /readyz 的数据库就绪超时（503、database_not_ready）、/healthz 正常（200）、具有正确凭据的认证请求在池耗尽后返回脱敏 database_error（500），并核对 SQLx 获取超时与 readiness 超时的运行时日志。拒绝响应不得包含 access_token、refresh_token 或 id_token。解除阻塞后验证原阻塞请求、就绪状态和正常认证。记录聚合耗时和结果，只有全部完成及容器清理后发布证据。此模式无法证明 HTTP 客户端断开后的任务取消、获取 permit 后取消或连接建立时故障。

复跑：

```bash
python3 scripts/check_k0_runtime_baseline.py \
  --source ../keylo --expected-sha 55b7ea758d1892a84533fc4485d16e11a7ebec2f \
  --http-pool-failure --confirm-disposable-local-docker \
  --output ../k0-http-pool-failure-result.json
```

默认重新执行 locked release build。若本地保留先前已通过真实 schema fixture 验收的同一二进制，可额外指定 `--verified-binary-evidence docs/design/fixtures/K0_KEYLO_SCHEMA_CATALOG.json`；严格核对完整源码提交、tree、Rust 工具链、二进制 SHA-256 和先前 fixture 清理标志。结果保存证据来源摘要。此选项仅适用于 HTTP 连接池故障模式。

新增两项执行器单元测试（合计 24 项），已通过；12 项 CI 触发范围单元测试通过。

真实运行结果：[K0_HTTP_POOL_FAILURE.json](fixtures/K0_HTTP_POOL_FAILURE.json)，SHA-256 `839b83a4dad6b59e7e986db78f37593ee0b6518e460fb0336c172f6df50fad2d`。冻结源码 `55b7ea758d1892a84533fc4485d16e11a7ebec2f`，tree `4190cbf3f12be81f44f74b0999647966f960d9c2`；Rust 1.100.1、PostgreSQL 17.12、Redis 8.6.2、46 项真实迁移。二进制来源为已通过结构验收的相同冻结基线二进制，SHA-256 `506f215674f231f322ad5061778714e0756b6dbc703a057623ca1db05f426505`；执行器摘要及先前证据文件摘要均已复核。历史冻结依赖不替代主线安全修复。

- 两轮均确认唯一应用连接在受控表锁下被阻塞，且认证拒绝直到响应返回后仍保持阻塞。HTTP 500 / database_error：30004.236 ms、30004.268 ms；两轮均核对实际 SQLx pool timeout 日志。
- HTTP 503 / database_not_ready：2002.712 ms、2002.383 ms；两轮均核对 readiness timeout 日志。两类拒绝中 4/4 无凭据字段；期间 /healthz 2/2 返回 200。
- 释放锁后，原阻塞请求 2/2 返回 401，/readyz 2/2 返回 200，有效认证 2/2 返回 200 且正常签发访问令牌。
- 执行器退出 0、专用容器清理确认，源码工作树干净。此前尝试因 Sprite I/O 导致构建、容器创建或工具链命令超时，未发布失败运行的伪测量。重启专用 Docker 后前台复跑实际通过。

此结果说明旧认证路径在受控池耗尽时可保守拒绝，但约 30 秒的实测错误延迟仍需纳入 K1.1 超时预算及 K1.2 实现设计。独立单连接池故障测试不用于冻结生产性能阈值；HTTP 客户端断开、permit 获取后的取消、连接建立故障及自然负载归因仍未验证。

## 10. 隔离角色授权证据

两库实际迁移后的角色/ACL 已实测，受限角色的正负授权及回滚均通过。详见 [消费者和数据库清单中的角色授权证据](KEYLO_K0_CONSUMER_SCHEMA_INVENTORY.md)。Keylo 45 张表、Keystone 39 张表和 9 个序列均为 fixture 启动角色所有。实际部署授权和未来运行角色的最小权限仍待验证。

## 11. SQLx 连接建立停滞及交付前取消

独立探针在原冻结基线 `55b7ea758d1892a84533fc4485d16e11a7ebec2f` 增加单一示例文件，不修改 HTTP 或生产运行时代码。隔离提交 `5f3fa6ffd1a5f4b95d4399dc564d429fc6a950b7`，tree `78b62447d4b9eb24b3b85148163090bfff903b4c`；Rust 1.100.1、SQLx 0.9.1、PostgreSQL 17.12。使用 locked release build 和专用本地数据库，原始结果 [K0_SQLX_CONNECTION_FAILURE_PROBE.json](fixtures/K0_SQLX_CONNECTION_FAILURE_PROBE.json)，SHA-256 `cefbe00ed35d32cf52b0d3a9238e7d5ff4b8190a918311d6d926e9c5af4793e4`。

- 五轮均在 loopback 明文 PostgreSQL 模拟入口接收实际 startup packet（协议 3.0），保持 TCP 已建立并不回应；配置获取预算为 500 ms，实际 SQLx 超时分别为 501.210、501.963、501.047、500.995、501.006 ms。随后同一地址转发至真实 PostgreSQL、同一池恢复查询，5/5 通过。
- 五轮均在真实 PostgreSQL 的 `after_connect` hook 内实际取得 backend PID，并在 hook 阻塞时取消获取任务。取消至 join 的观测范围 0.069–0.098 ms；后续同一池创建新的物理连接，backend PID 与第一次不同，5/5 完成获取及实际查询。该时间只表示任务取消到 join 的观测，并非服务器事务取消、网络清理或实际 HTTP 客户端断开延迟。
- 执行器退出 0，源码 commit/tree、例程及执行器摘要复核通过，专用容器清理确认。新增单元测试后合计 26/26 通过，CI 触发范围 12/12 通过，Rust 示例格式检查通过。

从基线创建独立 worktree，复制本仓库 [Rust 例程](../../scripts/k0_sqlx_connection_failure_probe.rs) 至其 `examples/k0_sqlx_connection_failure_probe.rs`，仅提交该例程。使用 执行器（历史脚本 `check_k0_sqlx_connection_failure.py` 已删除） 传入 `--source`、`--expected-sha`（实际完整提交）、`--base-sha 55b7ea758d1892a84533fc4485d16e11a7ebec2f`、`--confirm-disposable-local-docker` 与全新 `--output`；必要时追加 `--docker-sudo` 及 `--target-dir`。该测试补齐受控 startup 停滞及连接交付前的 permit 后取消场景，仍未覆盖 TLS 握手、连接已交付后 SQL 执行期间断线、HTTP 断开、生产连接池配置及自然负载异常。

## 12. HTTP 客户端主动断开后的锁等待

在同一冻结基线、原始已验收二进制及单连接池上运行 HTTP 断开观察执行器（历史脚本 `check_k0_runtime_baseline.py` 已删除）。三轮使用外部实际事务锁住 users，通过 `pg_blocking_pids` 证实应用 PostgreSQL backend 正在等待该事务；向认证入口发送错误凭据后，主动关闭 HTTP TCP socket 双向，不接收 HTTP 响应。保持原事务锁，采样约两秒；然后释放锁，验证正常健康、就绪及有效认证请求。实际结果 [K0_HTTP_DISCONNECT.json](fixtures/K0_HTTP_DISCONNECT.json)，SHA-256 `af811382d46fe5a98e9c7457b66dbfc74312094095852636ffae5e9b121b4fca`。

- 3/3 观测到客户端关闭前应用 backend 被同一个事务阻塞；每轮 32 次采样。在 2040.671、2047.293、2010.896 ms 的观测窗口末，三轮原 backend 均仍在等待，未观察到锁持续持有时等待解除。旧运行时不能满足约两秒内及时回收该类等待的期望。
- 锁持有时 healthz 3/3 返回 200。释放锁后 readiness 和有效认证均 3/3 返回 200；专用容器清理、完整源码和执行器摘要复核通过。
- 该观测不证明 HTTP handler 内部是否已经被 drop，不区分 SQLx 清理与 PostgreSQL 取消信号，也不证明正确凭据请求在断开后的副作用。两秒为本次实验窗口，不是已经冻结的生产 SLA。K1.2 须结合明确的请求生命周期、数据库操作取消/超时预算验证资源回收及无不当凭据或状态写入。

复跑使用第 9 节相同隔离命令，将 `--http-pool-failure` 替换为 `--http-disconnect` 并使用全新输出路径。27 项执行器单元测试及 12 项 CI 范围测试通过。

## 13. SQLx TLS 握手失败与恢复

基于冻结 K0 源码 `55b7ea758d1892a84533fc4485d16e11a7ebec2f` 的独立单例程提交 `8327539a02682f7216edccefda1e6b6cd38a417f`（tree `cba2d231573b9d9f8256c3216f0888294417695a`），使用原 Cargo.lock、Rust 1.100.1、SQLx 0.9.1 与 PostgreSQL 17.12。执行器创建独立临时 CA、错误 CA 和带 127.0.0.1 IP SAN 的服务端证书。连接选项固定 VerifyFull，无明文降级。原始结果 [K0_SQLX_TLS_PROBE.json](fixtures/K0_SQLX_TLS_PROBE.json)，SHA-256 `5a0228b3755c5b548b72f83fb25f26c7a9c03d29758e8bd1b481bb35f09b76e8`。

- 5/5 错误 CA 被客户端拒绝，具体错误为 SQLx Io、InvalidData、UnknownIssuer；不是任意网络错误。
- 5/5 受控入口收到 PostgreSQL SSLRequest 后返回 N，SQLx 返回 Tls 错误且读取 EOF，没有发送明文 startup。
- 5/5 入口返回 S 后收到实际 TLS ClientHello，持续不返回 ServerHello；预算 500 ms，实测 PoolTimedOut 分别为 501.322、502.010、502.118、501.217、501.319 ms。
- 5/5 同一池、同一地址、同一 VerifyFull 策略恢复到真实 PostgreSQL，查询 pg_stat_ssl 确认加密且 SELECT 1 成功；闭池后代理均观察 TCP reset，不声称优雅 TLS close_notify。这项观察不等于已建立连接执行 SQL 时异常断开。
- 执行器退出 0，fixture 清理确认，源码工作树干净；29 项框架单元测试和 12 项 CI 范围测试通过，Rust 例程格式检查通过。此前失败尝试未产生正式证据：容器内 exec 权限设置失败改为入口安装证书，错误 CA 类型和隧道关闭分类按实际锁定依赖行为修正。

复跑：从冻结基线建立独立 worktree，将 [例程](../../scripts/k0_sqlx_tls_probe.rs) 复制至该 worktree 的 `examples/k0_sqlx_tls_probe.rs`，仅提交该文件；运行 执行器（历史脚本 `check_k0_sqlx_tls.py` 已删除），传入 `--source`、`--expected-sha`（例程提交完整 SHA）、`--base-sha 55b7ea758d1892a84533fc4485d16e11a7ebec2f`、`--confirm-disposable-local-docker` 与全新 `--output`；可附加 `--docker-sudo`、`--target-dir`。要求本机 OpenSSL、psycopg、Docker 与锁定 Rust 工具链。专用 CA 和密钥不进入证据文件或仓库。

仅覆盖独立 SQLx 入口受控 TLS 失败、严格验证及连接池恢复，不验证 Keylo 生产连接选项、真实远程 TLS、证书轮换、已建立连接执行期间断线或 HTTP 请求取消；不冻结生产超时值。

## 14. 已建立 PostgreSQL 连接的执行中断线

基于冻结 K0 源码的独立例程提交 `27c77e84ba54a84e0f23f71147de3f870e4389a2`（tree `418bba8b2133697f69dfc91be6337242401bea49`），使用原 Cargo.lock、Rust 1.100.1、SQLx 0.9.1、PostgreSQL 17.12。原始结果 [K0_SQLX_TRANSPORT_PROBE.json](fixtures/K0_SQLX_TRANSPORT_PROBE.json)，SHA-256 `275cef4e2202da204d1d227e7cfa4acd9d001409c03ffd1a8910883a7da9b5e7`。

- 5/5 通过真实事务先写入未提交标记，再执行 advisory lock 查询，通过另一连接的 pg_blocking_pids 确认原 backend 正被受控锁阻塞。
- 5/5 主动关闭 loopback 代理两侧 TCP，不发送 SQL 取消信号、不发送 COMMIT；客户端 SQLx 均返回 IoUnexpectedEof。注入至任务返回耗时 0.108–0.186 ms；此为本地客户端观察，不是服务端取消或生产网络 SLA。
- 5/5 客户端出错后、释放锁前的单次采样仍显示原 backend 被阻塞。解除外部锁后 5/5 确认原 backend 退出、未提交标记不存在、同一池获取不同 PID 的新 backend 且 SELECT 1 成功。
- 执行器退出 0、源码工作树干净、专用容器清理确认；31 项框架单元测试、12 项 CI 范围测试和 Rust 格式检查通过。

复跑：从冻结基线创建独立 worktree，将 [例程](../../scripts/k0_sqlx_transport_probe.rs) 复制至 `examples/k0_sqlx_transport_probe.rs`，仅提交此文件；执行器（历史脚本 `check_k0_sqlx_transport.py` 已删除） 传入 `--source`、`--expected-sha`（完整提交）、`--base-sha 55b7ea758d1892a84533fc4485d16e11a7ebec2f`、`--confirm-disposable-local-docker` 和全新 `--output`。可附加 `--docker-sudo`、`--target-dir`。

本实验验证明文 SQL 执行中断线及无 COMMIT 情形的事务回滚；不验证已发 COMMIT 后应答丢失、TLS 下的断线、真实网络、HTTP handler 生命周期或自然负载。客户端立即收到错误并不表示服务端立即停止执行；后续契约应分别约束请求结束、数据库操作结束及状态可见性。

## 15. 自然负载下的短锁等待观测

使用冻结基线原始 Release 二进制（与 schema fixture 的源码 tree、工具链和 SHA-256 完全匹配），PostgreSQL 17.12、Redis 8.6.2、46 项迁移、单实例池 10、共享 CPU 0–3。启用 PostgreSQL `log_lock_waits=on`、`deadlock_timeout=1ms`（旧观测为 20 ms）；仅采集目标 application_name 的实际完成 heavyweight lock 日志，不导出原始 SQL、凭据或 PID。单独以 advisory lock 校准，实际取得 6.015 ms 完成事件及一条 still-waiting 事件，绝不计入自然负载。原始结果 [K0_NATURAL_SHORT_LOCKS.json](fixtures/K0_NATURAL_SHORT_LOCKS.json)，SHA-256 `deeb67b2cee98fa438e8ad277ec763185dfefa30ea92256178cd94dae4890243`。

三组分别执行原四并发混合工作负载与十二并发同账号热点登录（每轮 100 请求：20 有效登录、20 未知账号、30 readiness、30 JWKS）。热点使用每轮独立账号与固定但不同的种子；负载运行期间不注入额外锁。两种 profile 并发数、账号分布不同，不能把差异归于某一单独因素。

- 600/600 请求状态与凭据签发符合预期（480 次 200、120 次 401）。
- 混合负载三轮均无达到日志阈值的完成锁等待；吞吐 61.304–61.798 req/s，HTTP p99 310.167–319.271 ms。不表示没有小于 1 ms 的锁等待。
- 热点负载三轮分别有 46/38/45 个低于 20 ms 完成事件（共 129，观察范围 1.716–19.435 ms），5/2/1 个不低于 20 ms 的事件（共 8，范围 21.985–280.763 ms）；137 条 still-waiting 事件单独计数。HTTP p99 分别 929.895/899.992/875.219 ms，吞吐 58.552–65.225 req/s。
- 实测显示热点 profile 在自然并发下出现数据库锁竞争，但日志聚合没有 request-to-lock 关联，无法证明具体 SQL、锁或等待导致单次 HTTP 长尾。日志阈值以下、未完成等待、LWLock、日志开销及共享环境干扰仍未覆盖；不冻结生产性能阈值。
- 执行器完整退出、fixture 清理确认、源码工作树干净；34 项框架单元测试、12 项 CI 范围测试通过。

复跑（全新输出路径；默认 locked release build，或添加 `--verified-binary-evidence docs/design/fixtures/K0_KEYLO_SCHEMA_CATALOG.json` 复用完全匹配的原始二进制）：

```bash
python3 scripts/check_k0_runtime_baseline.py \
  --source ../keylo --expected-sha 55b7ea758d1892a84533fc4485d16e11a7ebec2f \
  --natural-short-locks --confirm-disposable-local-docker \
  --output ../k0-natural-short-locks-result.json
```

## 16. 正确凭据 HTTP 断开与认证状态副作用

采用冻结源码原始已验收二进制、实际 46 项迁移、PostgreSQL 17.12 与 Redis 8.6.2、单连接池和显式 multi_session 策略。六个新合成账号分别执行两种受控断开时点，各三轮：锁住 users（查询用户前）或锁住 refresh_sessions（认证成功审计已写入、会话插入前）。通过 pg_blocking_pids 和目标账号的审计计数确认实际阶段；主动关闭 HTTP socket 双向，不接收响应；维持外部锁约一秒，再释放锁并等待约两秒。使用单条聚合 SQL 获取会话数、Token 行数、仍有效且匹配当前 Token 的行对数与 auth.token.success 审计数，绝不导出标识、令牌、哈希或明文凭据。原始结果 [K0_VALID_AUTH_DISCONNECT.json](fixtures/K0_VALID_AUTH_DISCONNECT.json)，SHA-256 `64bcbe36adfcafbe59b0b4c79f60ff647f76860d0f0fb638fad62da23c04c5ae`。

- 6/6 确认原 backend 在客户端断开前被阻塞；6/6 每轮 39 次采样，锁释放前仍在等待。healthz 6/6 为 200。
- 查询用户前断开三轮：释放锁后 2012.416–2013.529 ms 的观测末，三个状态计数及成功审计计数均为零。
- 会话插入前断开三轮：断开前已经出现 auth.token.success；释放锁后 2010.739–2012.237 ms 的观测末，每轮仍有一条成功审计，但会话数、Token 行数和有效行对数均为零。
- 随后 readiness 6/6 为 200，正常正确凭据阳性对照 6/6 返回 200，并且每轮会话、Token 行、有效行对及成功审计计数恰增加 1，证明聚合查询和会话签发路径可用。
- 35 项框架测试、12 项 CI 范围测试、真实 fixture 清理、源码工作树检查均通过。

受控时点的零会话不证明所有断开位置都没有持久化或重放风险，也不证明后台任务永久不会恢复。六轮数据库锁等待仍存续说明应分别验证资源回收与状态效果，而不是通过客户端断开推断服务端取消。后半段发现成功审计早于会话持久化；K1.1 契约需区分凭据校验通过、会话提交成功与响应发送/接收边界，不允许把成功审计等同于已交付令牌；K1.2/后续会话阶段应增加相应故障矩阵。未观察 handler 内部 drop、数据库取消信号、单会话接管、Redis 状态全部副作用、已提交后响应丢失或生产策略。

复跑使用第 15 节命令，将模式替换为 `--valid-auth-disconnect` 并使用新输出路径；可追加完全匹配的 schema fixture 二进制证据。

## 17. 锁等待日志观测开销配对比较

在冻结基线原始二进制、同一临时实例、固定四 CPU 亲和性、数据库池 10、multi_session、合成全局认证额度 2000 下执行六组 AB/BA 平衡配对。每组两轮各 100 次请求，同种子、同 12 并发热点 profile，不同合成账号（避免前序账号的限流状态）。两组均保持 deadlock_timeout=1ms，仅在轮间通过 ALTER SYSTEM / SIGHUP 改变 log_lock_waits 并确认设置；先预热再测量。两组均运行相同的 10ms 目标间隔观测线程，在请求窗口内记录实际 tick 间隔；在请求窗口外读取聚合日志。原始证据 [K0_LOCK_OBSERVATION_OVERHEAD.json](fixtures/K0_LOCK_OBSERVATION_OVERHEAD.json)，SHA-256 `269da5a0023c0dc7afca781d305176c728252630806a2889c9e4c1ee84a8206f`。

- 1200/1200 HTTP 状态及签发行为符合预期（960 个 200、240 个 401）。关闭日志的六轮均无目标完成/partial 日志；开启的六轮共捕获 163 个低于 20ms 的完成事件与 20 个更长事件（最大 487.065ms）。
- 每组按 (开启/关闭 - 1) × 100% 计算，只比较同配对。吞吐变化 +1.963%、-3.979%、+4.407%、-0.981%、-19.454%、-12.187%，中位数 -2.480%。HTTP P99 变化 -4.534%、-4.105%、+10.435%、-2.870%、+50.110%、+40.049%，中位数 +3.782%。Keylo 进程 CPU 时间变化中位数 +0.689%。
- 第 5、6 组开启日志时 HTTP P99 1254.316/1264.542ms；关闭日志 835.599/902.928ms，开启组也有较多或较长完成锁等待。不能因存在关联就判定日志本身造成长尾；关闭组缺锁事件观测，同一实例跨轮累积状态、共享资源、日志成本及随机调度仍可能影响结果。
- 1889 个观测线程间隔样本，最大 14.510ms，无达到 50ms 样本。本次未见该线程的大调度间隔，不等于没有 VM 暂停、局部调度、其他进程停顿，也不能回溯归因旧异常。两臂均为 1ms 死锁检测，不是相对于默认 deadlock_timeout 的完整观测成本。
- 37 项框架测试、12 项 CI 范围测试、源码/二进制摘要及临时资源清理复核通过；首次运行因命令行参数覆盖 ALTER SYSTEM 无法切换日志，未生成正式证据，调整配置后完整复跑通过。

复跑使用第 15 节命令，模式替换为 `--lock-observation-overhead`，新输出路径。可使用严格匹配的 schema fixture 二进制证据。当前结果支持在后续性能验收中保留无观测对照与单独的诊断运行，不支持冻结生产阈值或宣称旧长尾根因已识别。

## 18. HTTP handler 取消传播的隔离直接观测

原始冻结基线 `55b7ea758d1892a84533fc4485d16e11a7ebec2f` 上单一隔离提交 `3dec17387b335d2de5ca11ea8683f7c6386a8c75`（tree `8d4301be316a1826c6a351708c0b8c8b1deafea6`），[观测补丁](../../scripts/k0_auth_cancel_observation.patch) 仅在 auth_token handler 增加静态阶段标记和 Drop guard（39 行），未修改认证、SQL、超时或连接池行为，不写入生产运行时代码。使用原 Cargo.lock 的 locked Release build、原始工具链，专用临时 PostgreSQL/Redis、46 项迁移、单连接池和 multi_session。原始证据 [K0_AUTH_CANCEL_OBSERVATION.json](fixtures/K0_AUTH_CANCEL_OBSERVATION.json)，SHA-256 `ee7840623ae4b0e974d70658e811a44bbafee1955e643cdbc521f4478d74c558`。

- 重复第 16 节两个断开时点各三轮，单请求窗口确认实际 pg_blocking_pids、关闭 HTTP socket，并按有序标记确认 future 的局部 guard Drop；未输出账号、原始 SQL、凭据或令牌。
- 查询用户前三轮均观察 `entered → user_lookup_pending → drop:user_lookup_pending`，会话插入前三轮均观察 `entered → user_lookup_pending → user_lookup_completed → session_insert_pending → drop:session_insert_pending`。六轮均在仍持有外部锁时观察到 Drop，之后未观察到该 handler 恢复或成功返回。
- 6/6 原数据库 backend 在 Drop 已出现的同一锁持有窗口仍被阻塞。锁释放后观察约两秒，6/6 无新增 session/Token，较晚三轮保留早期成功审计；随后正常登录 6/6 完成全部阶段、`returned_success` 与相应 Drop，并验证状态计数增加。
- 此为带最小观测补丁的运行结果，直接区分 handler future 局部资源销毁与数据库端等待结束；旧原始运行时实验已观察同类外部行为，但不直接证明原始 handler 的内部状态。没有捕获 PostgreSQL CancelRequest 或 SQLx 内部连接回收时序，不声称精准取消时间、未提交事务立即回滚或所有 HTTP 路径一致。
- 40 项框架测试和 12 项 CI 范围测试通过；完整源码/patch/tree、二进制与证据摘要复核，fixture 清理确认，原始冻结二进制未被替换。

复跑：创建冻结基线独立 worktree，原样应用观测补丁并单独提交；执行器使用 `--auth-cancel-observation --observation-base-sha 55b7ea758d1892a84533fc4485d16e11a7ebec2f`、独立源码路径、对应完整提交 SHA、新输出路径、显式 fixture 确认；默认 locked build，可额外使用 `--observation-target-dir` 指向专用编译缓存。不允许使用原始二进制复用证据模式。

后续实现验收应同时验证三层边界：HTTP handler 已结束、数据库操作与连接已回收、状态写入/审计与响应边界符合契约。不能用任何单一层的成功代替另外两层。

## 19. PostgreSQL 取消协议及池恢复观测（执行器已实现，真实结果待验收）

分类代理（历史脚本 `check_k0_pg_cancel_wire.py` 已删除） 支持单一隔离明文 PostgreSQL fixture，固定回环监听和上游；仅对 startup 与完整 CancelRequest 分类计数，原样转发，不保存 SQL、认证内容、BackendKeyData 或取消密钥。任何不支持的 startup 类型均使证据验证失败。通过真实 psycopg CancelRequest 阳性对照（SQLSTATE 57014、原外部锁仍持有、连接可复用）在六轮认证断开实验前后校准。每轮记录持锁时与释放后 readiness 完成时的计数、原 backend 是否复用，以及有界观测时间。readiness 耗时不是 SQLx 内部 permit 精确回收时间。

复跑沿用第 18 节隔离源码及参数，增加 `--pg-cancel-wire`。可独立 locked build；也可在本模式显式使用 `--verified-binary-evidence` 指向第 18 节既有 locked build 证据，配合 `--observation-target-dir`。复用必须验证干净源码、单独观测补丁、基线 SHA、完整 Git tree、Cargo.lock、工具链和二进制摘要，其他隔离观测模式不开放该复用路径。实验仍须实际启动独立 PostgreSQL/Redis 并执行全部控制与六轮测量。

当前 45 项框架测试和 12 项 CI 范围测试通过，包含分片 CancelRequest 转发回环测试、分类、证据来源及结果校验负例。真实 fixture 尝试尚未完成：首次构建因冷环境读取延迟主动停止，两次严格复用尝试均在读取 Rust 编译器版本时超时，尚未产生真实数据库观测结果，未启动临时数据库。保留证据分支，不将这些测试视为阶段验收。不得依据本节宣称应用未发送取消信号、连接回收完成或生产阈值成立。

环境恢复补充：后续复跑已通过严格 Rust 版本与二进制匹配，但先后遇到 Docker 信息查询超时和初次 PostgreSQL 初始化超过默认 45 秒；后者退出时 Docker 删除命令也超时。按该次独立 fixture 标签人工确认两个容器全部清理，无真实取消测量。新增 `--fixture-startup-timeout`（默认 45 秒，45 至 600 秒），只调整临时 PostgreSQL/Redis/应用就绪等待和 Docker 命令等待上限；Docker 命令默认仍至少 60 秒，创建默认仍至少 120 秒。未修改 HTTP 请求、连接池、取消对照或锁实验判据。新增单测确认不会缩短显式 Docker 命令上限，46 项框架与 12 项 CI 范围测试通过。使用 300 秒 fixture 等待参数继续隔离运行，尚须实测和清理结果，不能据此认定阶段通过。

第二次环境恢复：300 秒临时环境等待配置允许两项依赖启动，真实 PostgreSQL 已观测到阳性对照的 advisory lock 等待。但原有 libpq cancel 调用和代理一次性连接关闭路径未能有界结束；未执行六轮认证请求。通过独立监控连接中止该次合成等待，停止执行器后按独立标签确认临时容器及目录清理，整轮作废，未产出 fixture 结果。修复代理：完整 CancelRequest 转发后仅有界等待 PostgreSQL EOF，不依赖客户端先发 FIN；阳性对照使用支持超时的 libpq cancel_safe，合成查询额外使用 15 秒 statement_timeout 防止失败时线程无限等待，必须验证用户取消 SQLSTATE 57014 及明确错误原因，不能以 statement_timeout 冒充取消。代理报告任何 relay_error 即拒绝证据。新的真实回环测试在客户端不主动半关闭情况下验证 EOF；应用的 SQL 超时及六轮断开判据未改变。46 项框架和 12 项 CI 范围测试通过；真实数据库复跑待验收。

修复后实际复跑通过前置真实 CancelRequest 阳性对照并启动隔离 Keylo；第一轮 HTTP 断开观察到用户查询等待阶段 Drop，之后正常登录对照在既定 12 秒读取期限内超时。未完成后置阳性对照及六轮实验；未发布成功 JSON，已确认该轮精确标签容器清理。无法据此归因为应用本身、代理或云调度。

## 20. 正常登录直连与代理配对诊断（执行器）

诊断助手（历史脚本 `check_k0_login_relay_diagnostic.py` 已删除） 采用同一隔离二进制、PostgreSQL、Redis、CPU affinity 与单连接池，四组 direct/relay/relay/direct，每组重新启动应用、独立合成用户并确认旧 runtime backend 不再存在。每组记录启动与注册耗时、正常认证 HTTP 状态/超时、静态 handler 标记首次观测时间、应用进程 CPU 时间、DB wait_event_type 分类及监测最大采样间隔。成功响应须验证标记序列及 session/token/audit 各一条；失败为诊断观测而非通过。不会记录 SQL、凭据或响应内容；时间是采样上界而非准确事件时间。12 秒 HTTP 请求期限保持，未注入取消或负载。真实结果待验收。

复跑：沿用第 18 节隔离源码和参数，替换 `--pg-cancel-wire` 为 `--login-relay-diagnostic`，可使用第 19 节严格匹配的隔离二进制证据和 `--fixture-startup-timeout 300`。输出独立诊断 JSON；`all_controls_passed=false` 不得视为取消实验通过。48 项框架和 12 项 CI 范围测试通过。

首次配对诊断因冷环境临时密钥生成超过固定 60 秒启动期限而退出，未创建容器。将两项临时密钥生成命令纳入既有 fixture 启动参数（默认仍至少 60 秒），不修改 HTTP、SQL 或取消观测期限。48 项框架及 12 项 CI 范围测试复验通过；300 秒环境启动参数复跑尚待真实结果。

### 20.1 实测四组正常登录通过

原始证据 [K0_LOGIN_RELAY_DIAGNOSTIC.json](fixtures/K0_LOGIN_RELAY_DIAGNOSTIC.json)，SHA-256 `f1890026f24fcecc1cf2e0fe1c113bad609fc3919ae41dab2b0e3b3cacb1209c`。2026-12-15 隔离 PostgreSQL 17.12、Redis 8.6.2、46 项迁移、单连接池，严格验证上一节对应隔离二进制及工具链，全部临时容器清理确认。四组注册和正常登录均 HTTP 200 且正确签发；每组完整 handler 标记和 session/token/audit 计数一致。

- 直连组：399.587 ms、375.168 ms；进程 CPU 370、340 ms。
- 代理组：376.053 ms、413.300 ms；进程 CPU 360、370 ms。每组恰有一个代理 startup，无 CancelRequest、无 invalid 或 relay_error。
- 四轮各五次 DB 状态采样，最大间隔 108.511 ms；观察到 idle/Client，三组另观察到 active/IO。采样不能精确归因各阶段。

此前断开后的正常登录 12 秒超时没有在本次无注入正常登录中复现；不能推出代理无开销、云环境无停顿、取消后连接无问题或旧超时根因已确定。仅支持继续原判据六轮断开复跑，不冻结生产阈值。48 项框架及 12 项 CI 范围测试通过。

## 21. 取消后恢复对照失败证据保存

在四组普通登录通过后，使用原 12 秒期限复跑六轮取消实验，前置真实 CancelRequest 阳性对照通过；前三轮用户查询阶段断开及恢复正常登录完成，第四轮在会话插入阶段观测到 Drop，之后正常登录再次达到读取超时（执行器原正向断言路径）。实验未完成六轮、未执行后置协议阳性对照，未发布成功 JSON；精确标签 `a2f4dec3eb9542ed3df6e57c` 下临时容器全部清理确认。不能从普通登录对照推断取消后连接行为，也不能据此确定第四轮根因。

新增恢复登录阶段采样及失败证据分支：保持原 HTTP 截止时间；记录已完成轮次、失败轮次、静态阶段标记、DB 等待分类、CPU 时间、状态计数和 wire 观测。失败以独立 kind `disposable_failed_auth_cancel_wire_diagnostic`、`all_controls_passed=false`、`post_control_executed=false` 保存，必须在清理成功后才发布，并返回非零退出码。绝不冒充六轮成功证据，不重试超时请求。49 项框架测试和 12 项 CI 范围测试通过。正在复跑采集，尚未确定根因。

### 21.1 实测失败诊断与长采样间隔

原始失败证据 [K0_AUTH_CANCEL_WIRE_FAILED_DIAGNOSTIC.json](fixtures/K0_AUTH_CANCEL_WIRE_FAILED_DIAGNOSTIC.json)，SHA-256 `0ef7ae3b592bbb2c1c95c385ce4bfd8959718f5255ebf9f6a0dc26c4f091a477`。执行器退出 1，fixture 清理确认，未执行后置取消对照，不能作为成功验收。

- 前置真实 CancelRequest 对照通过。用户查询断开前两轮完整对照通过，恢复登录耗时 364.013、316.511 ms；原 backend 在 readiness 后复用，断开至 readiness 窗口无转发 CancelRequest 或代理错误。
- 第三轮等待阶段 Drop 已在锁释放前观测；锁持有窗口实测 19539.345 ms（计划至少 1000 ms），释放后 readiness 1.954 ms、同 backend，窗口无取消或代理错误，未发现新增会话/Token/成功审计。
- 第三轮恢复登录超时实际 18799.505 ms，进程 CPU 增量仅 60 ms，诊断仅两次采样，最大采样间隔 18796.560 ms。静态标记到 user_lookup_completed，无 session_insert_pending。捕获 DB 状态 idle/Client；观测计数均为零。不将采样时刻当作精确事件时刻。
- 明显采样长间隔与低 CPU 增量提示环境调度、阻塞 I/O 或其他运行暂停可能影响结果，但不能仅凭这组数据证明 hypervisor 暂停或 bcrypt、SQLx、Redis 等某一组件的因果。没有证据支持放宽应用期限或把未完成的六轮标为通过。

下一步：使用独立低干扰、无数据库 I/O 的心跳采样与进程调度/CPU 单独观察，避免同一个 DB 查询阻塞采样器；同时保留原 12 秒超时及全部正负对照。仅在可观测稳定窗口复跑；标记环境受扰样本而不删除失败记录。

### 21.2 独立调度心跳（执行器）

取消协议模式增设独立 Python 子进程，使用单调时钟、20 ms 目标采样间隔与有界内存；采样期间不访问数据库、应用日志或文件，不共享诊断线程的 GIL。若存在应用四 CPU 之外的允许 CPU，使用其中一个；否则共享原四 CPU，并记录实际 affinity。子进程通过控制管道结束，由父进程回收；覆盖不足、样本溢出、子进程错误均不发布成功证据。

每轮分别关联锁持有观察、恢复登录实际 HTTP 交换和包含 DB/log 采样的观察窗口。记录最大完整采样间隔、与窗口相交的长间隔数量及最大相交时长；250 ms 为固定诊断标记而非业务性能阈值。长间隔只证明该独立采样进程在相应间隔没有记录 tick，不证明宿主机暂停；正常心跳也不能排除 Keylo 局部调度、DB 或 I/O 延迟。保留应用 CPU 增量、12 秒 HTTP 请求期限及失败证据；不因标记环境受扰而忽略失败或自动重试。53 项框架测试（包括真实子进程覆盖、回收与异常路径）及 12 项 CI 范围测试通过。真实六轮证据待复跑。

### 21.3 独立执行环境复验

Sprite 独立心跳复跑在启动阶段经 300 秒 Rust 版本查询后超时退出 1，未进入取消试验、未生成结果、无临时容器残留。上一候选完整 CI 49485091966 四项均通过，但不能代替真实取消协议验收。为避免重复冷启动和文件页等待，增加专用 GitHub Actions 历史实验入口（`k0-cancel-research.yml` 已删除）：只在证据分支的该文件变更时触发，不新增 main、PR、Tag 或定时触发器；独立 Ubuntu 24.04 runner，四 CPU 下限、锁定 Rust/Python 依赖与镜像摘要，按冻结基线及观测补丁重新构建并校验 Git tree，不复用 Sprite 二进制。隔离临时数据与原 12 秒请求期限、前后 CancelRequest 对照不变。仅上传清理成功后原子发布的聚合 JSON（含失败诊断），不上传运行日志、凭据或临时数据库。首次真实结果待验收。

### 21.4 离线结果验收器

新增 取消协议证据验收器（历史脚本 `check_k0_wire_evidence.py` 已删除），以冻结 base/tree/Cargo.lock、当前 runner、patch、生命周期、wire 与心跳助手摘要为来源检查，要求已完成六轮、前后真实取消阳性对照、HTTP/状态/阶段一致性、aggregate wire 计数、完整心跳窗口与清理确认。区分结构完整、心跳时间未受扰、与冻结基线状态一致三项结果；后两项任一不成立返回非零，不将环境受扰证据或状态差异当作验收通过。历史 CLI 命令已删除，当前验收使用 Rust 测试。验收器不能独立证明运行真实性，必须同时核对可信执行记录与原始 artifact 摘要；不从单个诊断推断生产性能或取消时序。55 项框架测试及 12 项 CI 范围测试通过。

### 21.5 独立环境真实六轮验收通过

GitHub Actions [独立实验 49490140136](https://github.com/bruceblink/Keylo/actions/runs/49490140136) 成功，执行证据提交 `4bec3510c78d67ef58a7e095acac23c94b01189c`。原始 [K0_AUTH_CANCEL_WIRE_HEARTBEAT.json](fixtures/K0_AUTH_CANCEL_WIRE_HEARTBEAT.json) 同工作流输出逐字节一致，SHA-256 `08fb08e5f94c81d4241b46b5ec0f25b5e4ec2866af4c217c65d2690cea702d8b`；[artifact 16855043126](https://github.com/bruceblink/Keylo/actions/runs/49490140136/artifacts/16855043126)，ZIP SHA-256 由 GitHub 记录为 `863d928f02fada38f5e327ad900b15fc2ec8fa89358d5b3d670d3be98af02175`（未独立下载 ZIP 复算）。Ubuntu 24.04 runner 同一冻结 base/tree/patch、Cargo.lock 与工具链重新构建，隔离观测提交 `0ac2c488abee15709f2ae88ba8eab86bb9c2adf0`，新 binary SHA-256 `5d21393a88cd3491c68b99f05f6ec118f6866d245cacad7da37fe0cf8d62a885`。不同构建环境的二进制摘要不要求相同，源码树及依赖来源一致。

- 前后 CancelRequest 阳性对照均通过，真实 PostgreSQL SQLSTATE 57014、锁仍持有且控制连接可复用。六轮均在外部锁释放前观测到 handler pending guard Drop；六轮原 backend 在锁持有窗口仍等待，释放后同 backend 恢复 readiness，耗时 1.172–3.272 ms。
- 断开至 readiness 六个观测窗口均零转发 CancelRequest；全局 startup=3、cancel=2（均为阳性对照）、invalid=0、relay_error=0。仅适用于该隔离明文代理与受控路径，不证明其他路径、TLS 或生产运行时。
- 外部锁观测 1003.775–1027.260 ms，六轮恢复登录 297.878–331.327 ms，CPU 增量 290–320 ms，全部 HTTP 200 且签发状态符合预期。断开后无新增 session、token 或有效行对；查询用户前三轮无成功审计，会话插入前三轮各保留一条早期成功审计。
- 心跳 1145 个样本，23.006703 秒全轮窗口，最大间隔 20.398 ms，无达到 250 ms 的长间隔，四 CPU 与应用共享；不能回溯证明 Sprite 异常或冻结生产阈值。
- 原始 JSON SHA-256 与工作流打印摘要一致，新离线验收器返回 complete=true、clean_timing=true、baseline_state_matched=true、trials=6、observed_app_window_cancels=0、fixture_cleanup_confirmed=true；CI 独立清理检查成功。55 项框架测试及 12 项 CI 范围测试通过。

本项取消协议及受控连接恢复观测完成；保留旧失败证据，不重复运行成功对照来追求更低延迟。下一项为隔离验证 COMMIT 应答丢失及单会话接管取消的状态边界，仍未通过 K0/K1.1 全部门禁。

## 22. COMMIT 应答丢失的隔离配对探针（待真实验收）

新增 [SQLx 探针](../../scripts/k0_sqlx_commit_ack_probe.rs) 和 隔离执行器（历史脚本 `check_k0_sqlx_commit_ack.py` 已删除），采用冻结源代码及锁定 SQLx 0.9.1，在唯一临时 PostgreSQL、新建合成标记表、单连接池、明文回环代理环境中验证直接提交阳性对照和五组配对。第一臂识别完整 Simple Query COMMIT，在转发前关闭两侧连接；第二臂识别服务端精确 CommandComplete(COMMIT)，不向 SQLx 交付该消息或后续 ReadyForQuery，并关闭两侧连接。两臂都要求客户端实际 I/O 错误、原 backend 退出、同池新 backend 恢复；独立连接观察第一臂没有标记、第二臂恰有一条标记。事务提交前均观察到标记对独立连接不可见。仅输出类别及计数，不保存协议负载、凭据或标识；不重试 COMMIT。

该实验用于区别提交未执行与提交已执行但应答未交付；不能将任一种客户端 I/O 错误直接认定为回滚，也不证明主机崩溃后的持久性、HTTP 客户端响应、真实网络或认证重放语义。执行器只接受冻结基线上单独添加该 Rust 示例的干净提交，使用 Cargo locked build、独立临时数据库和精确标签清理。57 项框架测试、12 项 CI 范围测试、Rust 格式检查通过；实际编译、真 PostgreSQL 和故障注入未验收。

### 22.1 五组配对真实验收通过

独立 GitHub Actions [49491429173](https://github.com/bruceblink/Keylo/actions/runs/49491429173) 全部步骤成功。原始 [K0_SQLX_COMMIT_ACK.json](fixtures/K0_SQLX_COMMIT_ACK.json) SHA-256 `811565269f4db6d6f376693840737acb22b380765821c5722bc8e72bb54c6ae3` 与工作流打印摘要逐字节匹配；[artifact 16856545262](https://github.com/bruceblink/Keylo/actions/runs/49491429173/artifacts/16856545262)，GitHub 记录 ZIP SHA-256 `15483fd26c0d19447f6ce8c00d4df5cae29ca85a8e6292e206d8059c20afbca5`（未独立下载 ZIP 复算）。工作流提交 `4d541cdb6c34c8216664aa0449b3fb788de84dd7`，隔离示例提交 `ce4652bfb62ccde15d3bce8cdd94ea6d8f478103`、tree `de41f45e7bad2b124f1dc4e1cadb884af035aaf4`；同冻结 Cargo.lock、SQLx 0.9.1、Rust 1.100.1、PostgreSQL 17.12。源码、runner 及 raw JSON 摘要核对、五组判据和独立清理复核通过。

- 直接提交阳性对照：提交成功、独立查询恰有一条标记。
- COMMIT 未转发：5/5 实际返回 IoUnexpectedEof、独立查询 0 行，客户端错误返回耗时 0.096247–0.131118 ms。
- 已观察服务端 CommandComplete(COMMIT) 但未转发应答：5/5 实际返回同类 IoUnexpectedEof、独立查询恰一行，错误返回耗时 40.753269–41.348769 ms。
- 10/10 未提交标记对独立连接不可见，原 backend 退出后同一单连接池通过新 backend 查询恢复。无自动重试。耗时为本 fixture 局部观察，不冻结生产阈值。

证明相同客户端传输错误可能对应不同的已提交状态；权威操作必须保守处理结果未知且不自动补偿/重试。仍不证明认证事务实际提交后应答丢失、HTTP token 交付、崩溃持久性或真实网络。K1.2/K1.3 须在真实后端固定向量中验证未确认提交不得允许认证、额度自动回补或 OAuth state 恢复。下一项：单会话接管取消状态观察。

### 22.2 当前主线 Rust 集成测试复验

2026-12-18 UTC 在当前工作树使用现有 Rust 集成测试
`rate13_postgres_lost_commit_ack_returns_unavailable_without_replay`，通过本机回环
PostgreSQL 代理在实际 SQLx 连接上丢弃服务端 `CommandComplete(COMMIT)` 应答。测试命令为：

```bash
cargo test --locked --test k1_postgres_security_state \
  rate13_postgres_lost_commit_ack_returns_unavailable_without_replay \
  -- --ignored --nocapture --exact --test-threads=1
```

测试使用一次性 `postgres:17-alpine` 容器，容器内 `server_version=17.12`，镜像摘要为
`sha256:84962f84a57fd2e6333de040999ad81cb6497e10bbf428579955fec06c5db325`。结果为
`1 passed; 0 failed; 24 filtered out`，容器删除后复查无遗留。该测试实际验证：服务端已经
确认第一次 COMMIT 时，客户端收到 `RatePairDecision::Unavailable`；独立连接观察两条状态均已
提交，之后显式发起的第二次操作在恢复连接上成功，两个状态计数各增加到 2。测试没有自动重放
第一次操作。

本次只使用 Rust 集成测试和 PostgreSQL Docker 服务，没有运行 Python 单元测试、集成测试或
GitHub CI。它覆盖当前 PostgreSQL 安全状态适配器的单次 COMMIT 应答丢失和连接池恢复，不能
替代冻结探针的五组故障矩阵，也不能证明认证 HTTP 事务、Token 交付、真实网络、TLS、主机崩溃
持久性或生产部署行为。历史 `check_k0_sqlx_commit_ack.py` 已删除；本次结果不把历史执行器的
未运行状态写成通过。

## 23. 单用户会话强制接管取消（研究专项已验收）

源码中强制接管先以独立 autocommit UPDATE 撤销旧 refresh session，再记录接管/认证审计，随后独立事务创建新 session 与 Token。新增 单用户接管取消探针（历史脚本 `check_k0_single_session_cancel.py` 已删除），沿用冻结基线隔离 lifecycle patch 与单连接池，显式 `single_user_session`。六个新合成账号分别建立旧会话、普通登录 409 冲突对照，两臂各三轮：锁定旧 session 行使撤销 UPDATE 等待；或锁定 refresh_session_tokens 表使旧会话已撤销、新 Token 尚未插入。通过 pg_blocking_pids、静态生命周期标记与已提交聚合状态确认阶段，然后关闭 HTTP socket，在锁释放前观察 Drop 并释放后等待至少两秒。后一臂锁表期间不查询或虚构 token_rows/active_pairs，释放后再单独观察完整计数。记录旧 refresh token 实际成功/拒绝以及恢复登录，再核对新增状态。前一臂允许记录撤销 UPDATE 在 handler 取消后仍可能提交的真实结果（没有接管审计），不能预设回滚。加入独立 DB-free 心跳覆盖持锁与恢复对照。58 项框架与 12 项 CI 范围测试通过，未将合成期望当作真实证据。运行模式 `--auth-cancel-observation --single-session-cancel --observation-base-sha 55b7ea758d1892a84533fc4485d16e11a7ebec2f`；当前不启用缓存二进制复用。未涵盖 single_principal_session 其他主体、真实业务 COMMIT 应答丢失、生产性能。真实 fixture 验收见下一小节。

### 23.1 2026-12-15 独立真实验收与安全边界

独立 GitHub Actions [49492771662](https://github.com/bruceblink/Keylo/actions/runs/49492771662) 全部步骤成功，含隔离工作树、固定镜像、六轮真实实验与容器清理。原始 [K0_SINGLE_SESSION_CANCEL.json](fixtures/K0_SINGLE_SESSION_CANCEL.json) SHA-256 `7f86f787ef737ea0e80adc2cd1c100ac07ac9f472d3dcbca72740cd479d18c28`；[artifact 16856970618](https://github.com/bruceblink/Keylo/actions/runs/49492771662/artifacts/16856970618) ZIP SHA-256 `852abf5739e9e6c349cd99e927e1bd8bd9db7c533b0129168790892e07e0e496`。已独立下载归档、核对两个摘要及日志打印的原始 JSON 字节，复算 runner、helper、heartbeat helper、observation patch 摘要并调用原 helper 的 `verify_trials` 通过。固定源码 tree `8d4301be316a1826c6a351708c0b8c8b1deafea6`；PostgreSQL 17.12、Redis 8.6.2、Rust 1.100.1、单连接池，46 个迁移。独立 heartbeat 1261 样本，最大间隔 20.318 ms，零受扰窗口；临时容器清理确认。

- 撤销前阻塞（3/3）：HTTP handler 在 user_lookup_completed 后 Drop，锁释放前原 backend 仍阻塞；释放后旧会话已撤销、活跃 session/token 对为零，未创建新 session 或 token，也未增加接管审计或认证成功审计。旧 refresh 实际返回 401，恢复登录 200。
- 撤销后且新 token 插入前阻塞（3/3）：handler 在 session_insert_pending Drop，释放前原 backend 仍阻塞；释放后旧会话保持撤销、无替代 session/token，但已记录一次接管审计及新增一次认证成功审计。旧 refresh 实际返回 401，恢复登录 200。
- 两臂均保持初始普通登录 409 冲突对照，六轮 readiness 及恢复登录均为 200。观察只证明冻结基线在此受控场景中的实际状态，不证明业务接管原子性、即时撤销、生产性能或其他主体策略安全。

本专项的研究判据通过，但业务一致性缺口已被真实复现：取消可能撤销唯一旧会话而没有签发替代会话，接管审计与结果也可能不一致。K2 统一会话必须将撤销、替代会话持久化及相应审计的事务边界、提交结果未知与重试策略作为显式验收条件；K0/K1.1 当前不提前实现 K2，不将普通 CI 或此实验成功作为全阶段验收。实际业务 COMMIT 应答丢失尚未验证；保留 Draft 及其余门禁。

## 23.2 实际认证会话 COMMIT 应答丢失（研究专项已验收）

复用冻结基线 `55b7ea758d1892a84533fc4485d16e11a7ebec2f` 的隔离 lifecycle tree `8d4301be316a1826c6a351708c0b8c8b1deafea6`，在单连接池、`multi_session`、明文 loopback PostgreSQL 中运行真实 `/v1/auth/token`。新增 业务提交故障执行器（历史脚本 `check_k0_auth_commit_ack.py` 已删除），只在 session_insert_pending 静态生命周期窗口同一连接观察到两条 INSERT CommandComplete 后，识别精确 Simple Query COMMIT。六个独立合成账号按两臂交替三轮：禁止转发 COMMIT；或转发 COMMIT 后丢弃精确 CommandComplete(COMMIT)。关闭两侧连接，不自动重试，不保存任何 SQL、凭据、Token 或 PostgreSQL 私有标识。

预先登记验收判据（不是实测结果）：两臂均必须返回同一 500 公共错误且响应无任何凭据字段；第一臂独立观察到零 session/Token，第二臂恰一个活跃 session/Token 对；两臂可能保留前置认证成功审计（当前冻结实现要求恰一条）。原 backend 退出，readiness 恢复且新 backend 上再次登录成功，新增一个有效会话；完整生命周期标记、独立心跳和容器清理必须核验。任一边界不匹配不得发布成功结果。实际行为仍需核对，不将通用 SQLx 结果或单元测试当成业务实测；仅研究多会话密码登录，不涵盖强制接管、refresh rotation、生产网络与负载。

新增帧长度、精确 COMMIT/两条 INSERT 判据和两种持久状态回归；本地框架单测 62/62 通过。本地无 Rust/Docker，独立 [真实研究 CI 49495402622](https://github.com/bruceblink/Keylo/actions/runs/49495402622) 已启动，候选 `c458300b42de440e81f461c64553a36d8e7a6122`；仅在真实运行、raw JSON、源码/归档摘要、完整心跳及清理证据核对通过后，才标记本专项完成。保持 Draft PR #48 当前 CI 不受影响，禁止提前合并或进入 K1.2。

### 23.2.1 首次实际运行失败与契约修正

[独立运行 49495402622](https://github.com/bruceblink/Keylo/actions/runs/49495402622) 在真实环境准备、冻结树核验和容器启动后，首次故障 HTTP 请求到达 `verify_http_pool_denial` 时失败，错误为 authentication database error contract changed。HTTP 500 与 access_token 缺失检查已通过，但精确公开响应比较失败；未完成六轮、未发布 JSON，独立清理步骤通过。不能据此认定实际 session/Token 持久状态或精确代理切断判据已完成。

冻结基线 [src/errors.rs](../../src/errors.rs) 将 `AuthError::DatabaseError(_)` 一律映射为 HTTP 500，响应为 `{"code":1006,"error":"database_error","message":"Database error"}`；日志诊断 `Failed to create refresh session` 不是公开错误码。原执行器误把内部诊断当公开错误码，本次仅修正严格断言，不修改产品错误映射或放宽持久状态判据。新增负例覆盖内部诊断、凭据字段、错误状态和非整数 code；区分失败诊断类型、提前停止、保留已完成轮次与脱敏固定比较，发布失败 JSON 后仍退出 1。无原始 HTTP 响应、Token 或 SQL 输出。64 项本地框架单测全部通过。

[重跑 49506946713](https://github.com/bruceblink/Keylo/actions/runs/49506946713) 使用候选 `0c48d99af93226aca5a470c59ea59382a03017af`，真实结果待验收。另：原 PR 候选 `bb5d23591ab6a4e0f0923e7e0764399e9773be02` 的 [CI 49492800819](https://github.com/bruceblink/Keylo/actions/runs/49492800819) 四项通过；已将先前完成独立验收的单会话证据候选 `79f1832ef0c23d011e1a23e7493c4f78f052bf2b` fast-forward 到 PR #48，新的 [候选 CI 49506749802](https://github.com/bruceblink/Keylo/actions/runs/49506749802) 待通过。真实业务 COMMIT 专项仍在独立证据分支；未进入主线或 K1.2。

### 23.2.2 原始证据离线验收（工具已实现）

新增 业务 COMMIT 离线验收器（历史脚本 `check_k0_auth_commit_evidence.py` 已删除）。必须提交可信运行日志打印的原始 JSON SHA-256 及该次运行的精确 scripts 快照，不能用后续变更的 runner/helper 代替。验收器复核冻结基线/tree、Cargo.lock、运行时与四个脚本/补丁摘要、固定镜像、数据库版本、迁移数、真实六轮状态和公开错误契约、原 backend 退出及新 backend 恢复、代理计数、完整心跳窗口与清理标记。失败诊断、缺失轮次、错误摘要、错误持久状态或不完整心跳均拒绝；完整但调度受扰的结果不当作干净时序通过。调用者须另外关联真实 GitHub Actions 运行、下载 ZIP 并核对其摘要及日志。新增 synthetic 正负例，65 项本地框架测试通过；此时重跑仍未取得真实 JSON。

```bash
python3 scripts/check_k0_auth_commit_evidence.py /path/to/result.json \\
  --expected-sha256 "$EXPECTED_SHA256" \\
  --scripts /path/to/exact-run-checkout/scripts
````

### 23.2.3 真实业务 COMMIT 应答丢失六轮验收通过

[独立真实运行 49506946713](https://github.com/bruceblink/Keylo/actions/runs/49506946713) 所有步骤成功。下载 [artifact 16861549789](https://github.com/bruceblink/Keylo/actions/runs/49506946713/artifacts/16861549789)，独立复算 ZIP SHA-256 `3f8bfc8d58ddfbc14cd79f5146d19d8cdcc3ab48e805a949d342c3aad6c68fd8` 与原始 [K0_AUTH_COMMIT_ACK.json](fixtures/K0_AUTH_COMMIT_ACK.json) SHA-256 `be5619d39efc1db0539d4a6ab99a69f607c2bdc5f712edc4ecc11ec09e8028c0`，与 Actions 打印摘要及原始 JSON 字节完全一致。离线验收器复算该次运行 runner/helper/heartbeat/patch 四个摘要并验证 complete、clean_timing、baseline_state_matched、fixture_cleanup_confirmed 均为 true，before_commit_zero_pairs=3、after_commit_one_pair=3。工作流提交 `0c48d99af93226aca5a470c59ea59382a03017af`，实际隔离源码 `81bd9657cbd5157cec4830db98ca0116e668da48`、tree `8d4301be316a1826c6a351708c0b8c8b1deafea6`、Rust 1.100.1/PostgreSQL 17.12/Redis 8.6.2、46 项迁移、单连接池。代理 startup=7，cancel/invalid/relay_error 均为 0。独立心跳 235 样本，最大间隔 20.180 ms，完整窗口无受扰，容器清理确认。

- COMMIT 未转发 3/3：已收到两次 INSERT 确认，HTTP 500/1006/database_error 且无凭据字段，独立查询 session/Token/活跃对均为 0，成功审计 1 条；后续显式恢复登录 200 后产生 1 个活跃会话对及第二条成功审计。
- COMMIT 已转发但 CommandComplete(COMMIT) 未转发 3/3：同一 HTTP 500 和公开错误契约、无凭据字段；独立查询 session/Token/活跃对各 1，成功审计 1 条；显式恢复登录 200 后出现 2 个活跃会话对及第二条成功审计。
- 两臂六轮均从旧 backend 退出、readiness 200 到新 backend 登录成功，处理器标记在 session_insert_pending Drop，故障请求耗时 249.482–278.440 ms（隔离环境 HTTP 全流程，不是 COMMIT 延迟或生产 SLO）。

本次确认真实密码登录在相同公开失败响应下可出现不同已提交状态。不得依据 HTTP 500 推定事务回滚，亦不得认为未交付的凭据对应会话不存在。后续 K1.2/K1.3 权威写入须保持不确定提交拒绝、禁止自动回补/恢复已消费状态；K2 统一会话须明确未交付会话、事务原子性、可控幂等重试与成功审计定义。当前未声称真实生产、单会话强制接管的 COMMIT 应答丢失、refresh rotation 或其他业务事务已验证；不改变本阶段范围或门禁。

## 23.3 冻结基线 A/A 性能校准（事前登记，待真实运行）

本次仅研究 K0 性能比较的环境噪声。两臂均为未修改的冻结基线 `55b7ea758d1892a84533fc4485d16e11a7ebec2f`，同一 GitHub Actions Ubuntu 24.04 job、同一锁定构建产物、相同 PostgreSQL/Redis 镜像与四 CPU 共享 affinity、连接池大小 10、并发 4。先完成锁定 release 构建，再按 AB、BA、BA、AB 顺序启动八个独立临时 fixture，完全串行，不共享数据库、会话或 Redis 状态。每臂保留三个固定种子各 100 次请求（20 成功密码登录、20 未知账号登录、30 readiness、30 JWKS）；总计 12 个配对试次、2400 次计量请求，不计预热及控制请求。完整保存各臂原始聚合结果和摘要，检查相同二进制、runner、镜像、依赖版本、迁移、表、CPU affinity、负载组成、状态码、受控锁、Redis 拒绝与恢复、清理；任何不一致均停止，不产生通过结论。

事前登记的**候选噪声预算**：每个匹配种子的方向无关比率取 max(A/B, B/A)，分别统计十二个比率的中位数与最大值。吞吐量中位数比率不超过 1/0.90（对应候选 B/A 吞吐量至少 90%）；成功和未知账号登录 p95 各不超过 1.15；混合 p99 不超过 1.25。四项最大配对比率均不超过 2.0。仅当所有判据均满足才判为本次候选噪声预算内；若超限则如实保留全部数据并退出非零，不删除长尾、不事后扩大预算。拟用的比较容差不是用户批准的正式阈值，不构成生产 SLO 或容量承诺。后续是否将其中一部分正式冻结为非劣效门禁，须依据独立复验和 K0 评审另行决定。

历史常规吞吐约 52–64 req/s，但已有 22.058 req/s、混合 p99 2818.678 ms 的异常，不得排除。此协议仅为同主机不同 fixture 的短窗配对，十二个配对不是十二次独立主机复验；最近秩 p95/p99 仍是每种子内统计，不合并百分位数。保留锁等待样本及数据库计数，但不从它们推断逐请求原因；未增加逐请求独立心跳或独占主机隔离，不能排除调度干扰。若预算未满足，应先复验和定位，而非进入优化或把历史异常视为可忽略。

执行器（历史脚本 `check_k0_performance_calibration.py` 已删除） 与单测已实现，72 项本地框架单测通过（其中六项新增校准测试）。真实运行需独立取得并核对八臂原始结果、摘要、候选源码、清理和完整配对结果；不改变 PR #48 的 Draft 状态，不提前进入 K1.2。

### 23.3.1 独立执行与离线验收

[独立测量工作流 49513756808](https://github.com/bruceblink/Keylo/actions/runs/49513756808) 使用候选 `f0a7832aefdde681b3544c5f0e104571ab878af0`，已启动；未宣告真实结果。新增 离线校准证据验收器（历史脚本 `check_k0_performance_calibration_evidence.py` 已删除），核对独立 CI 日志的 result.json SHA-256、精确测量 checkout 的 runner 和 calibration script 摘要、八个独立原始文件以及所有配对、统计量和结论的重新计算。完整但超预算的证据可核验，并保留非零退出；缺失、篡改或重新选择样本不能通过。累计 73 项本地框架单测通过。

```bash
python3 scripts/check_k0_performance_calibration_evidence.py /path/to/aggregate-artifact \
  --expected-sha256 "$EXPECTED_SHA256" \
  --scripts /path/to/exact-run-checkout/scripts
```

正式阈值及 K0/K1.1 阶段门禁仍未关闭；原 PR #48 已 fast-forward 到先前真实业务 COMMIT 证据候选 `64d38289c82e5b2f42566d683c1c7008e308e326`，[候选 PR CI 49513209146](https://github.com/bruceblink/Keylo/actions/runs/49513209146) 尚未结束。新性能测量保持独立证据分支，待真实数据核验后再同步。

### 23.3.2 首次真实 A/A：证据完整，原候选噪声预算未通过

[独立运行 49513756808](https://github.com/bruceblink/Keylo/actions/runs/49513756808) 完成全部八个独立 fixture、12 个配对试次及 2400 次计量请求。运行按事前登记判据以 exit 1 结束；清理及归档步骤成功。下载 [artifact 16866041748](https://github.com/bruceblink/Keylo/actions/runs/49513756808/artifacts/16866041748)，ZIP SHA-256 `6631a4422b2ada46a7683b3167957c54381b3a2dd9964ffd440c779b60db574a`，九个 JSON 文件逐个与独立 CI 日志 SHA-256 一致；[原始 K0_PERFORMANCE_AA_FIRST.json](fixtures/K0_PERFORMANCE_AA_FIRST.json) SHA-256 `745dcc30e639e8dd9583952aee6945ca8316978514f7f957369251bb2a47e204`，已逐字节核对仓库回读。完整汇总包含所有八臂结果与独立原始 SHA-256；可以用 runner 原规范 JSON 序列化（indent=2, sort_keys=true, allow_nan=false, LF 结尾）恢复每个 arm 文件，摘要须匹配。原离线验收器在精确测量脚本下复算：evidence_complete=true、within_proposed_noise_budget=false、thresholds_approved=false，退出 1 是正确的否决，不是框架崩溃。

- 吞吐量中位/最大方向无关比率 1.011878 / 1.040403（预算 1.111111 / 2.0），通过；24 个试次吞吐范围 68.401–73.352 req/s。
- 成功密码登录 p95 中位/最大比率 1.018225 / 1.056418（预算 1.15 / 2.0），通过。
- 混合 p99 中位/最大比率 1.018225 / 1.056418（预算 1.25 / 2.0），通过。
- 未知账号登录 p95 中位/最大比率 1.398415 / 2.070386（预算 1.15 / 2.0），**两项均超限**。24 个试次该 p95 范围 4.341–15.201 ms，12 个配对绝对差中位 2.768 ms、最大 6.168 ms；1217 次自然锁等待快照中阳性 0，此采样不能排除短于采样窗口的锁等待，亦不能归因至 CPU、bcrypt、SQLx 或 Redis。所有数据保留，不改阈值、不删除长尾、不使用本轮覆盖此前 22.058 req/s 的异常。

运行时冻结源码与二进制一致，runner SHA-256 `78cdbc69d9b58fe22d63bb1b56f05d15a25c8109d87334e6c109c73c1a2f525e`，二进制 SHA-256 `ce09e3d50b2f34466da14a8a7f31e32b1ce500d460a0fe9fba939ab297f7934a`，Rust 1.100.1、PostgreSQL 17.12、Redis 8.6.2、46 次迁移。相同源码但不同主机运行之间不要求二进制 SHA 相同；各次同主机各臂必须一致。PR #48 候选 `64d38289c82e5b2f42566d683c1c7008e308e326` 的 [CI 49513209146](https://github.com/bruceblink/Keylo/actions/runs/49513209146) 四项已通过，K0 性能门禁未关闭。

### 23.3.3 独立原协议复验与未知账号登录负载诊断（事前登记）

下一次独立工作流先使用原测量精确 checkout `f0a7832aefdde681b3544c5f0e104571ab878af0`，重复完全相同 A/A 规则。无论是否超预算均保留独立结果；不得用复验成功覆盖首次失败。第二专项使用 诊断执行器（历史脚本 `check_k0_unknown_login_diagnostic.py` 已删除） 与新增显式 `--unknown-login-profile`，保持冻结应用源码、数据库镜像、pool=10、并发=4、每个 fixture 的原预热及锁/Redis 控制；两臂 AB、BA、BA、AB，各固定三种子。A 保持原 mixed 负载；B 仅将原位置的 20 次成功密码登录替换为 20 次 readiness，其他请求位置、数量、状态码、未知用户名种子不变。每个 fixture 300 次计量请求，共 2400 次；每个种子内 20 个未知账号请求的独立脱敏延迟样本按原提交顺序保存，逐项重算最近秩 p50/p95/p99、12 个配对有方向的 p95 毫秒差和比率、全体配对中位及最大差。此为诊断，不设事后通过阈值；只在完整数据、精确来源与控制条件一致时可接受证据。阴性或反向结果照常保存。

注意：闭环四 worker 模型中替换请求改变到达速率、后台负载与数据库写入；该对照只能说明整个混合负载变化与拒绝路径延迟的关系，不能单独归因 bcrypt/CPU、锁或调度。原 A/A 比较规则不变，尚未达到正式性能门禁。77 项本地框架单测通过；[独立工作流 49526889600](https://github.com/bruceblink/Keylo/actions/runs/49526889600) 使用候选 `89fe4ecd84ab762f3c347b77e721aab287c53075` 已启动；完成后核对两份独立归档及摘要，继续按 K0/K1.1 顺序推进，暂不进入 K1.2。

### 23.3.4 主线依赖变更与冻结基线的区分

最新 main 对照：`43b96131ae185ec8b3124c9529afe6575217e568` 比历史冻结 `55b7ea758d1892a84533fc4485d16e11a7ebec2f` 前进一个提交，仅 Cargo.lock 的 ecdsa 版本从 0.17.0 更新至 0.17.1 及对应 checksum。提交说明为依赖安全修复，不涉及其他依赖或应用源码。[独立 main CI 49425431011](https://github.com/bruceblink/Keylo/actions/runs/49425431011) 四项已成功。PR #48 尚为 open/Draft，原候选 CI 通过不等于基于新 main 的验收；不回滚该依赖更新，不改已登记的冻结实验源码。K0/K1.1 最终候选应在保留新锁文件的前提下按项目 Rebase 规则同步 main，重新运行必要 CI 与精确新基线的性能校准，明确新旧依赖基线和证据作用范围。

### 23.3.5 第二次独立 A/A 与诊断中止（真实证据）

[独立真实工作流 49526889600](https://github.com/bruceblink/Keylo/actions/runs/49526889600) 总体 failure。使用原测量精确脚本 checkout，A/A 八 fixture、12 对种子、2400 请求全部完成，原判据 exit 1（continue-on-error 只允许独立诊断继续；结束步骤恢复失败）。末尾容器清理通过。下载 [A/A artifact 16871532698](https://github.com/bruceblink/Keylo/actions/runs/49526889600/artifacts/16871532698)，ZIP SHA-256 `c81d4b860c90be2d50654374ebe9b4779ad6256ef33ad87baf1fa370bea49b66`，九个 JSON 文件逐个核对真实日志；[完整 K0_PERFORMANCE_AA_REPEAT.json](fixtures/K0_PERFORMANCE_AA_REPEAT.json) SHA-256 `3cd0f2554a51595cd33f61716f86fe8a2c9251c74d19dcfb8f5fe90e52e764b1`，仓库回读完全一致。原验收器使用精确 runner 和 calibration 摘要离线复算，evidence_complete=true、within_proposed_noise_budget=false、thresholds_approved=false，退出 1。

- 吞吐量中位/最大对称比例 1.021497 / 1.172899，通过。
- 成功登录 p95 中位/最大 1.043312 / 1.754188，通过。
- 混合 p99 中位/最大 1.043312 / 1.754188，通过。
- 未知登录 p95 中位/最大 1.325803 / 2.624798，再次分别超过 1.15 / 2.0；24 个试次 p95 范围 6.022–26.017 ms，12 对绝对差中位 3.2325 ms、最大 16.105 ms。首次与独立复验均否决原候选噪声预算，不合并百分位、不删除长尾、不按较有利副本报告。短路径比较不能机械套用未经校准的相对阈值；正式阈值仍未冻结。

独立 mixed-load 诊断在 block-1-A、block-1-B 两个 fixture 运行完毕后中止，未产生八臂 result.json。下载 [部分 artifact 16872221213](https://github.com/bruceblink/Keylo/actions/runs/49526889600/artifacts/16872221213)，ZIP SHA-256 `154698b3566f0be216f78998d112e62bd1e90074302bfa796b6f9412de016b45`；[K0_UNKNOWN_LOGIN_PROFILE_FAILED_A.json](fixtures/K0_UNKNOWN_LOGIN_PROFILE_FAILED_A.json) SHA-256 `d2a1e4c4605445a9012dafbcaa5b424b3e3d4d0467782574bf746faf3820f83d`，[K0_UNKNOWN_LOGIN_PROFILE_FAILED_B.json](fixtures/K0_UNKNOWN_LOGIN_PROFILE_FAILED_B.json) SHA-256 `bba1a50a95b96d813fcadae17b86bd959bcc8ad4b145c4bb7471bc5f30f08444`；摘要与日志及仓库回读一致。仅完成两个 fixture、600 个计量请求；不能据此宣布按事前登记的完整诊断完成。

### 23.3.6 诊断执行器舍入一致性修复与重跑范围

中止报错为 throughput inconsistent with elapsed duration。原 runner metrics() 独立舍入 elapsed_seconds 至四位小数、throughput_rps 至三位小数，短控制臂 20261216 报告 0.038 秒及 2628.262 req/s，反推真实秒数约 0.038047957，属于该时长的合法舍入区间，但原固定相对误差 .001 错误拒绝。未改变测量、负载、应用行为、A/A 预算或其他验收条件；修复只针对独立 profile 校验：由报告值分别构造 ±0.00005 秒、±0.0005 req/s 的舍入包络，验证真实请求数可落在两者的乘积区间。使用 Decimal 运算；不是扩大性能容差。新增真实短控制数据的正例、不可能组合及完整诊断的拒绝回归，累计 80 项本地框架测试通过；已用修复后验证器重放两个原始 profile 文件的单臂校验成功。仍禁止将部分数据冒充完整证据。

仅重跑受工具缺陷中止的八臂诊断，保留两次有效 A/A 预算否决，不重复已经完整的 A/A 实验。诊断继续冻结原运行时 `55b7ea758d1892a84533fc4485d16e11a7ebec2f`，使用原 AB/BA/BA/AB 规则、全部样本和相同控制；完整结果取得后才决定下一次新 main 的前瞻性性能比较设计。不得因修复工具或通过单测而关闭 K0/K1.1，不直接修改产品实现或生产配置。

### 23.3.7 持久归档复验与诊断重跑

[定向诊断重跑 49528159860](https://github.com/bruceblink/Keylo/actions/runs/49528159860) 使用候选 `b8da7e6c4d9e700ac3d605439f3e4c2167943ebf`，已启动。独立工作流仅运行原诊断，不再次消耗资源重跑已经完整的 A/A 负结果。真实完整诊断结果待核验。

新增 持久 A/A 原始汇总验收器（历史脚本 `check_k0_archived_aa.py` 已删除）。归档 artifact 到期后，可直接读取仓库存证的完整 result.json，用独立可信运行日志的 SHA-256 校验原始汇总字节、复核精确历史脚本摘要，并在独立 Python 解释器中使用原校准脚本重放八臂规范 JSON 摘要和完整统计结论，不需要重新下载八个 arm 文件。它不声称可恢复原 ZIP 字节；初次验收仍须下载并核对原 ZIP 和九个原始 JSON。不得以当前 runner 替代精确历史脚本。在首次和第二次实际原始归档上复跑均确认 evidence_complete=true、within_proposed_noise_budget=false，退出 1 如预期。新增完整归档、错误可信摘要和缺失样本回归，累计 81 项本地框架单测通过。

```bash
python3 scripts/check_k0_archived_aa.py docs/design/fixtures/K0_PERFORMANCE_AA_REPEAT.json \
  --expected-sha256 3cd0f2554a51595cd33f61716f86fe8a2c9251c74d19dcfb8f5fe90e52e764b1 \
  --scripts /path/to/exact-run-checkout/scripts
```

### 23.3.8 真实 mixed-load 诊断已完整验收

[修复后工作流 49528159860](https://github.com/bruceblink/Keylo/actions/runs/49528159860) 全部步骤成功，八个独立 fixture、12 对种子、2400 计量请求；容器清理通过。下载 [artifact 16873745116](https://github.com/bruceblink/Keylo/actions/runs/49528159860/artifacts/16873745116)，ZIP SHA-256 `e6711826761b97dc7e2ff2681b47ef077677ccfb5356221f7c051fd847737329`，九个 JSON 文件各自 SHA-256 与工作流日志完全一致；[K0_UNKNOWN_LOGIN_PROFILE_COMPLETE.json](fixtures/K0_UNKNOWN_LOGIN_PROFILE_COMPLETE.json) 原始 SHA-256 `ad9961e438ab9e85d1977f5c73836fc43a9850952c41ffd8e93158a922482d65`，仓库回读逐字节一致，诊断验收器在精确运行脚本下复算 evidence_complete=true、paired_trials=12、thresholds_approved=false、production_slo=false。

- mixed 组 12 个试次的未知登录 p95 为 7.927–24.356 ms，中位 14.065 ms；替换成功登录组为 5.116–18.461 ms，中位 6.976 ms。两臂各保留 240 个未知登录延迟值，共 480 个。
- 12 个配对中 mixed 更慢 10、control 更慢 2；有方向绝对差中位 mixed-control = 7.2795 ms、范围 -5.218–16.053 ms，mixed/control 比率中位数 1.882365。
- 自然锁等待取样 mixed 654 次、control 26 次，均为零阳性。控制臂运行明显更短、采样数不等；不能排除短锁、池等待、CPU 调度、请求到达速率和其他差异。
- 结论：替换成功登录的完整负载与未知登录尾延迟有关，不能单独归因 bcrypt 或锁，也不是逐请求因果证明；保留两次原 A/A 预算失败和历史极端吞吐异常。此处验收的是诊断完整性，不是产品优化或正式性能阈值。

### 23.3.9 新 main 前瞻性 A/A holdout（事前登记，非正式阈值）

当前 main 精确 SHA `43b96131ae185ec8b3124c9529afe6575217e568`，与 23.3.4 核对一致。安全依赖锁文件更新后，以该精确、干净源码执行同一原 mixed 负载：同一锁定二进制、镜像、CPU affinity、pool=10、并发=4、三个固定种子每个 100 请求、AB/BA/BA/AB、八个独立 fixture、12 对、2400 请求。既有两次失败的 ratio-only 校准不变、更不重写，原四项比率判据与结论在新结果中独立报告。

前瞻性候选**噪声校准**：吞吐量、成功密码登录 p95、混合 p99 保持原相对判据；未知登录 p95 另行计算每个配对的绝对差 |A-B|（ms），新候选预算为中位差不超过 5 ms、最大差不超过 20 ms。历史两个实验的绝对差中位 2.768/3.2325 ms、最大 6.168/16.105 ms；本次选择向上取整的 5/20 ms 作为尚未观测的新数据的候选校准边界。此为根据已有训练数据选择的新度量与独立 holdout 检查，不是修改此前失败结果或以同一数据事后判通过。报告原比例和新的绝对差两个结论，任何新候选超限仍退出 1。即使 holdout 通过，正式产品非劣效、绝对延迟 SLO 和生产吞吐承诺均未获批准；不得把短路径可容许的测量噪声直接当作产品允许的回归预算。若 holdout 失败，保留结果并先提高隔离/测量精度，不循环扩大预算。

新 holdout 执行器（历史脚本 `check_k0_performance_holdout.py` 已删除） 有完整 raw 证据及独立复算路径；对原校准器只增加明确的 expected_sha 参数，旧默认 source 和原比率判据保持原样。历史精确脚本仍可通过已保存的 checkout 独立复算。五项新增测试覆盖原比例结论保留、单对极端差、其他门禁保留、旧基线/诊断拒绝、完整证据及缺失文件等，累计 86 项本地框架测试通过。此候选并非已冻结正式性能阈值；不修改应用、生产配置或其他阶段，不提前进入 K1.2。

### 23.3.10 新主线 Rebase 预演与 holdout 运行

[独立 holdout 49533555939](https://github.com/bruceblink/Keylo/actions/runs/49533555939) 使用候选 `2d4debbebb4110ef5a54c04b4a66027d6f0dc896`，已启动。真实结果尚待验收，不将编译或本地单测代替真实负载。

在独立 Keylo 研发验收环境建立 detached worktree，对该候选执行从旧冻结 `55b7ea758d1892a84533fc4485d16e11a7ebec2f` 到新 main `43b96131ae185ec8b3124c9529afe6575217e568` 的真实 git rebase 预演，保留 97/97 个线性提交（无合并提交、无冲突、无丢失提交），得到本地预演 SHA `4cc8e5401416b948239e56d38a0859460e991fbd`、tree `e82af84a235aa5fbd64c2ad2a7a9d250a2bbac7a`。预演前后树差异仅 Cargo.lock 四行（两增、两删），锁文件 blob 与新 main 完全一致。预演 worktree 清洁；86 项框架单测和 cargo fmt --all -- --check 通过。该环境未具备 GitHub 写入认证，push dry-run 拒绝；未修改 PR ref 或远端 main，不把本地预演当作远端已 rebase。正式候选将在完整 holdout 及其余门禁收敛后重新核对最新 main、确切证据分支与 PR head，保留原证据提交链并在授权渠道同步，重新执行完整候选 CI。禁止将旧 CI 继承至新 SHA。


### 23.3.11 新主线前瞻性 holdout 结果与原始证据

[独立运行 49533555939](https://github.com/bruceblink/Keylo/actions/runs/49533555939) 全部步骤成功；应用冻结源码为 `43b96131ae185ec8b3124c9529afe6575217e568`，执行器提交为 `2d4debbebb4110ef5a54c04b4a66027d6f0dc896`。八个独立 fixture、AB/BA/BA/AB、12 对、2400 次计量请求全部完成，原始证据和控制条件完整。Artifact 16876556875 ZIP SHA-256 为 `b9455fd06df938b75f64560d8a30fa7205aa73f304ad788cd70f03781299edc1`；九个解包文件摘要均与日志一致。[完整结果](fixtures/K0_PERFORMANCE_MAIN_HOLDOUT.json) 的 SHA-256 为 `b990dfbf43293b7bd66ad969f09f3708302e4ace09d110913392be6f7f75605a`（原始 UTF-8 字节精确归档）；已下载并以精确结果摘要独立复算。归档 GitHub blob 读回与原始文件逐字节一致。

- 吞吐量方向无关配对比率中位/最大为 1.019564 / 1.212459；成功密码登录 p95 为 1.016173 / 1.381310；混合 p99 同为 1.016173 / 1.381310。三项原噪声规则通过。
- 未知登录 p95 比率中位/最大为 1.294923 / 2.639206，原规则 1.15 / 2.0 再次失败；候选绝对差中位 2.2235 ms、最大 10.327 ms，事前登记的 5 ms / 20 ms 校准规则通过。
- 24 个试次吞吐量 56.552–72.612 req/s（中位 70.417）；未知登录 p95 3.827–16.627 ms（中位 7.4275）；成功登录 p95 与混合 p99 275.163–390.897 ms（中位 283.1625）。1222 个自然锁等待快照无阳性，不排除采样间隔内的锁等待。
- `evidence_complete=true`、`within_original_ratio_budget=false`、`within_proposed_holdout_budget=true`、`thresholds_approved=false`、`production_slo=false`。本结果为独立前瞻性测量方法校准的成功证据，并非产品回归放行。

### 23.4 优化前测试方法登记（待评审）

基于两次历史 A/A 失败与本次独立 holdout，建议短路径未知登录 p95 采用绝对差配对噪声校准 5 ms / 20 ms；其余三项保持原方向无关比率校准。仅在相同 fixture、二进制来源、负载、CPU、连接池、预热、种子和交错顺序可复验，且完整 A/A 噪声校准通过时，才允许对优化后的 A/B 结果形成性能结论。若同环境噪声超限、控制失败或缺证据，比较结论为不确定；不得重试至通过或删除异常数据。

拟保留吞吐量中位配对 B/A 至少 90%、成功登录 p95 中位配对 B/A 不超过 1.15、混合 p99 中位配对 B/A 不超过 1.25，作为隔离 A/B 比较的候选方向性判据。未知登录 p95 的 5/20 ms 仅度量测量噪声，**不自动转为允许回归的产品判据**。优化前须另行冻结该路径的产品非劣效判据及允许退化的边界，明确最坏配对和功能/故障行为的判定。所有性能比较必须同时通过功能、故障拒绝和持久状态不变量；不得由通过延迟测试替代。真实生产容量和 SLO 不在本隔离测量的批准范围内。

## 24. 阶段门禁

K0 部分证据已补齐，K1.1 仍为候选。保留实际运行数据、源码清单、已知差异及未验证项；不得基于本报告宣布 K0/K1.1 阶段通过。已补齐关键词命中路径和固定向量的逐项证据分类；独立研究和新版执行器已补充成功连接池获取分布及同配置重复、实际受控锁时长；独立 SQLx 探针已验证池耗尽超时、等待期取消、复用和关闭池拒绝；真实 HTTP 单连接池受控耗尽两轮已验证认证与 readiness 超时拒绝、无令牌和释放后恢复。独立新探针五轮验证明文 startup 停滞、连接交付前 permit 后取消及同池恢复；新异常仍无精确归因；HTTP 主动关闭三轮均观察到约两秒后的数据库锁等待仍存续，已记录旧运行时缺口；TLS 受控握手失败与严格验证恢复已完成五轮；已建立明文 SQL 连接执行中断线五轮验证客户端错误、释放受控锁后回滚与新连接恢复，断线后锁等待仍存在；提交应答丢失五组配对已验证同类客户端 I/O 错误对应零行或一行已提交标记；正确凭据断开六轮已补齐两种时点的有限状态观测（无新增 session/Token，后期断开保留早期成功审计）；隔离标记六轮已直接观测 handler 在等待期 Drop、同时数据库锁等待仍存续；独立环境取消协议六轮及前后对照真实通过，应用窗口零 CancelRequest、同 backend readiness 恢复；单会话强制接管取消两臂各三轮已真实观测旧会话撤销、无替代会话及审计差异；真实 multi_session 密码登录 COMMIT 两臂各三轮已验证相同 500/无凭据响应分别对应零或一个已提交活跃会话对，其他策略、refresh rotation、生产网络与负载未验证；自然热点负载实测 129 个低于 20 ms 的完成锁等待及 8 个更长事件、原混合组无达到 1 ms 日志阈值的事件；日志观测开销六组配对已实测、两组开启有明显长尾且无大于等于 50ms 的观测线程间隔；阈值以下、失败/取消及精确长尾归因、完整观测成本和性能阈值、实际部署角色权限、未来运行角色和其他契约缺口仍待验证，再进行本 PR 验收。K1.2 不提前进入。
