# 消费者兼容矩阵

2026-12-21：本矩阵及两个机器可读 fixture 保留 rc.2 前的消费者发现、调用证据及未验证边界。历史 decision（continue/adapter-required/defer/manual-review）和 required adapters 不代表 Keylo 承诺兼容 Keystone 的旧路由、协议变体或 UI。未来按标准 Keylo 产品契约在消费者侧重新接入、明确退役或继续 defer/manual-review，保留安全不变量但不建设旧接口兼容层。ForgeLab 和 Admin Web 保持 defer，未知生产消费者保持 manual-review；未获授权不执行真实迁移。新增功能由[身份与信任开发计划](../plans/KEYLO_IDENTITY_TRUST_DEVELOPMENT_PLAN.md)调度。

## 术语和边界

| 术语 | English | 职责 | 排除项 |
| --- | --- | --- | --- |
| 消费者 | consumer | 使用 Keylo 接口或协议的仓库、页面或未知生产调用方 | 不表示已完成真实接入 |
| 兼容矩阵 | compatibility matrix | 记录接口、证据、适配要求和决策 | 不执行网络调用或生产切换 |
| 适配器 | adapter | 在接口、认证、权限或数据结构不一致时提供转换 | 不自动绕过授权和撤权 |
| 未验证边界 | unverified boundary | 明确仍缺少的浏览器、部署、数据或生产证据 | 不得写成已兼容 |

## 使用规则

`KEYLO_CONSUMER_COMPATIBILITY_MATRIX.json` 必须覆盖现有外部消费者登记中的每个消费者。
每项记录 repository、source commit、contracts、evidence level、decision、required adapters 和 unverified boundaries。
`defer` 表示暂缓接入。`manual-review` 表示需要人工核对和批准。未知生产消费者必须保持 `manual-review`。

Rust loader 只读取仓库内两个 JSON fixture。它校验消费者覆盖、外部提交引用、决策词汇、ForgeLab 和 Admin Web 的 deferred 边界以及 unknown production 的人工复核要求。
重复序列化必须产生相同 JSON。该检查不访问网络，不读取凭据，不修改数据库或其他仓库。

当前矩阵不证明真实浏览器会话、生产 TLS/代理、多节点、消费者切换、ForgeLab 接入或 K11 迁移完成。
