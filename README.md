# AgnesProxy

多用户、低延迟的 [Agnes AI](https://agnes-ai.cn) 网关。单一 Rust 二进制，转发 `chat/completions`、图片生成/编辑、视频生成/查询，内置基于 **prompt 确定性 hash** 的槽位负载均衡与额度耗尽标记。

```
client ──(sk-agnes-xxx)──▶ AgnesProxy ──(sk-upstream slot N)──▶ api.agnes-ai.cn
                              │
                              ├─ 本地 Key 表 (SQLite)  多租户鉴权
                              ├─ 槽位状态机            hash 派生 / 探测 / 标记
                              └─ 内嵌 Web 控制台       /  (admin token)
```

## 为什么不是 new-api / one-api

| | new-api | AgnesProxy |
|---|---|---|
| 负载均衡 | 同优先级内**权重随机** | **hash(首条 user 消息) 确定性派生 + 顺序探测**（本项目的核心需求） |
| 额度模型 | 渠道/令牌配额 | 上游**账户级** Credits + RPM 双闸（402 长期 / 429 临时） |
| 改造量 | patch Go 源码 + 重新理解路由层 | 一个 axum crate |
| 常驻 | ~50–100 MB | 数 MB，SSE 零解析透传 |

图形化控制台已内嵌（原生 JS，无构建），用户/Key/槽位/日志全部可管。

## 槽位算法

```
seed = fnv1a64(第一条 role=="user" 消息的文本)
       ├─ 无 user 消息 → 第一条消息 JSON
       ├─ images/videos → prompt
       └─ 无 body（视频轮询）→ path + query
home = seed % N
for i in 0..N:  slot[(home+i) % N] 若 available → 选中，probe=i
```

性质：

- **确定性**：同一 prompt 永远先命中同一槽位；多轮对话的第一条 user 消息不变 → 会话粘性。
- **探测**：home 槽被标记（冷却/耗尽/失效）后，用同一 hash 顺序 +1、+2 找下一个未标记槽位（`probe` 字段在日志/控制台可见）。
- **退化**：body > 1 MiB 不解析 JSON（避免 base64 图片拖慢热路径），改用前 64 KiB 原始字节作种子，仍然确定性。

## 槽位状态机

| 上游响应 | 状态 | 恢复 |
|---|---|---|
| 2xx | `healthy` | — |
| **429**（RPM / 配额窗口） | `cooling` | 指数退避 30s→600s，自动到期 |
| **402**，或 **403** 且 body `code=insufficient_user_quota` / 含"额度不足"（余额 / Credits / 订阅耗尽） | `exhausted` | **粘滞**，需控制台复位或充值后复位 |
| **401 / 403**（Key 失效） | `invalid` | 粘滞，需换 Key |
| 网络错误 / 超时 | 不标记 | 换槽重试，只计失败 |

重试只发生在**响应头到达前**（402/429/401/403），最多 `max_retries` 次；一旦开始向客户端吐 body 就绝不重试，只记账。这样：

- 流式请求不会重复生成内容；
- 视频 `POST /v1/videos` 不会因重试创建重复任务。

## 视频的账户粘性（唯一的响应侧读取）

`GET /agnesapi?video_id=...` 在上游是按**创建该任务的账户**隔离的。因此在 `POST /v1/videos` 成功时，网关会缓冲 ≤256 KiB 的 JSON 响应体，取出 `video_id` 记一条内存映射（50k 条 / 24h TTL），轮询时直接钉到同一槽位。除这一处外，响应字节完全透传。

## 接口面

```
/v1/chat/completions      OpenAI 兼容（含 stream）
/v1/responses, /v1/messages
/v1/images/generations    文生图 / 图生图 / 多图合成
/v1/videos                POST 创建（异步）
/agnesapi?video_id=...    GET 轮询
/v1/models
/admin/api/*              管理 API（x-admin-token）
/                         控制台
```

鉴权：`Authorization: Bearer sk-agnes-...` 或 `x-api-key`。

## 运行

```bash
cp config.example.toml config.toml   # 填 admin_token + [[slots]]
cargo run --release
```

或纯环境变量：

```bash
AGNES_PROXY_ADMIN_TOKEN=xxx AGNES_PROXY_SLOTS="sk-a,sk-b,sk-c" cargo run --release
```

首次登录控制台：打开 `http://127.0.0.1:8090/`，填 admin token，点"生成 Key"拿本地用户 Key，把 `base_url` 指向网关即可。

```bash
curl http://127.0.0.1:8090/v1/chat/completions \
  -H "Authorization: Bearer sk-agnes-..." \
  -d '{"model":"agnes-3.0-flash","messages":[{"role":"user","content":"你好"}]}'
```

## 已知边界

- 未做每用户 RPM/配额限制（需求未含；表结构已留位）。
- 日志的 `latency_ms` 是 TTFB（响应头到达），流式总时长不在热路径统计。
- 客户端 `Accept-Encoding: gzip` 原样透传，网关不解压（省 CPU）；gzip 请求体无法解析出 hash 种子，退化为整包 hash（仍确定性）。
- 控制台无登录页（token 存 localStorage），建议仅内网/反代后面暴露。
- 402 不会自动探测恢复（探测要花额度）；由控制台复位或外部定时任务 `POST /admin/api/slots/{name}/reset`。
- **上游怪癖**：额度不足实际返回 `403 {"code":"insufficient_user_quota","message":"用户额度不足，剩余额度: ￥0.000000"}` 而非 402。网关按 body 里的 `code` 分类，否则会把好 key 误标成 `invalid`。
- 视频模型没有免费额度（文本/图片有体验价），未充值账户调 `/v1/videos` 会立即 403 额度不足；网关会照此标记槽位。
