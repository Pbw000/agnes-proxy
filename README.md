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

## 源码结构（v0.2 重写）

按子系统拆分，每个模块持有自己的数据与锁，跨模块只传最小上下文：

| 路径 | 职责 |
|---|---|
| `src/app.rs` | 运行时组合：`AppState`、路由表、启动/优雅退出 |
| `src/config.rs` | TOML + 环境变量，类型化并快速失败 |
| `src/gateway/` | 字节级转发、槽位重试/标记、视频任务钉位 |
| `src/responses/` | Responses API：借用式请求模型、翻译、类型化事件流、历史 |
| `src/slots/` | 上游槽位环、状态机、确定性选择 |
| `src/users.rs` | 网关 Key（sha256 寻址）与无锁 RPM 窗口 |
| `src/store/` | SQLite 持久化 + 单写线程（日志批处理 / 历史落库） |
| `src/guard/` | 按 IP 的 Bloom 失败环、翻转黑名单、无状态 PoW |
| `src/blobs.rs` | 内容寻址的 inline 图片存储（分片缓存） |
| `src/admin/` | 控制台 API、会话鉴权、内嵌前端 |
| `src/http.rs` / `src/error.rs` | 响应构造、头策略、类型化错误 |

热路径原则：转发的请求/响应体始终是 `Bytes`/流，不重新序列化；Responses 翻译层只借用请求缓冲；已知 schema 全部用 `#[derive(Deserialize/Serialize)]` 结构体，`serde_json::Value` 仅出现在测试与上游错误透传。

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

## 安全模型

- **上游 Key 加密存储**：`slots.key_enc = ChaCha20-Poly1305(seal)`（vendored `llm_auth`），明文只在内存。主密钥来自 `AGNES_PROXY_MASTER_KEY`（64 hex）或首次启动自动生成的 `data/master.key` —— **丢了它，库里的 Key 全部无法解密**。
- **管理员单账号**：无注册端点。首次启动用 `config.admin_token` 作为初始密码（用户名 `admin`），控制台内改密；密码以 HMAC-SHA256 keyed tag 存库（DB 泄露也无法离线爆破）。
- **会话**：HS512 JWT（8h），HttpOnly + SameSite=Lax cookie；API 客户端可用 `Authorization: Bearer <jwt>`。`x-admin-token` 保留给脚本。
- **防爆破（按 IP，无 HashMap）**：每个实例持有固定内存状态（`Box` 放在堆上），**失败环与黑名单是两把独立的 `RwLock`**（黑名单每次请求都要读，不能和登录写锁排队）：
  - 失败历史 = `BloomRing<8, 256>`，每 `guard_window_secs`（默认 120s）补一个窗口 ⇒ 16 分钟。失败次数 = 命中的窗口数，同一窗口内重复失败合并计 1 次。
  - 3 个窗口 → PoW 12 bits，4–7 个窗口 → 16 bits，**8 个窗口占满 → 长时间黑名单**。
  - 黑名单 = **2 槽翻转**，每 `guard_ban_secs`（默认 1800s）翻转一次；ban 写入两槽 ⇒ 实际封禁 30–60 分钟。固定内存、无过期记账。
  - challenge 无状态：`id = HMAC(secret, ip_hash‖difficulty‖minute)`，绑定难度 —— 难度一升旧答案立即作废。
  - **只返回状态码**：登录失败 `401` 空 body，challenge 只回 `{"c","d"}` 两个字段，封禁 `429` + `Retry-After` 且 body 为空 —— 不区分用户名/密码错，不泄露原因。
  - **中间件只挂在 API 端点**（`/v1/*`、`/agnesapi`、`/admin/api/*`）：被封 IP 拿 `403`/`429` 空 body，控制台静态资源仍可加载。
  - 失败环 / 黑名单按实例持有（不再用进程级 `static`），测试与多实例互不干扰。
- **网关 Key 独立 RPM**：固定 60 秒窗口，超限 429 + `Retry-After`，0 = 不限。

端到端验证脚本：

- `cargo test`：45 个单元测试 + `tests/e2e_text.rs`（进程内 mock 上游，覆盖 chat 非流式/流式、Responses 创建/续写/读回/删除、租户隔离、SSE 顺序、视频钉位、403 额度耗尽切换、RPM 上限）。
- `python test_ipguard.py`：失败阶梯 → 12/16 bits PoW → 封禁 → 代理 403 / 管理端 429。

## 控制台

| 页面区块 | 能力 |
|---|---|
| 上游密钥 | 新增 / 换 Key / 启用禁用 / 删除 / 单条测试 / 全部测试 / 状态复位 |
| 网关 Key | 生成（一次性明文）、行内改 RPM、启用禁用、删除、查看本分钟用量 |
| 请求日志 | 最近 100 条，含槽位与探测跳数 |

管理 API（除 `/login`、`/logout` 外均需会话）：

```
POST /admin/api/login          {username,password} -> JWT + cookie
POST /admin/api/logout
POST /admin/api/password       {old,new}
GET  /admin/api/overview
GET  /admin/api/slots
POST /admin/api/slots          {name,key,note?,enabled?}
PATCH/DELETE /admin/api/slots/{id}
POST /admin/api/slots/{id}/test
POST /admin/api/slots/test-all
POST /admin/api/slots/{id}/reset
GET  /admin/api/users
POST /admin/api/users          {name,rpm_limit?,note?} -> 一次性明文 key
PATCH/DELETE /admin/api/users/{id}
POST /admin/api/users/{id}/test
GET  /admin/api/logs?limit=100
```

## 接口面

```
/v1/chat/completions      OpenAI 兼容（含 stream），字节透传
/v1/responses             OpenAI Responses 协议（本地翻译成 chat/completions，见下）
/v1/responses/{id}        GET 读回 / DELETE 删除
/v1/messages              透传上游（Anthropic 风格）
/v1/images/generations    文生图 / 图生图 / 多图合成
/v1/videos                POST 创建（异步）
/agnesapi?video_id=...    GET 轮询
/v1/models
/admin/api/*              管理 API（x-admin-token）
/                         控制台
```

鉴权：`Authorization: Bearer sk-agnes-...` 或 `x-api-key`。

## Responses API（`/v1/responses`）

标准 OpenAI Responses 协议，**上游只收 chat/completions**：请求在本地翻译后走与 `/v1/chat/completions` 完全相同的槽位选择 / 探测 / 标记循环。

```
POST   /v1/responses                   创建（stream / 非 stream）
GET    /v1/responses/{id}              读回已存响应
GET    /v1/responses/{id}/input_items  完整条目列表（历史 + 本轮输出）
DELETE /v1/responses/{id}              删除
```

- **会话状态在本地**：`previous_response_id` 命中内存热缓存（默认 4096 条）或 SQLite 一行 —— 每轮把整段 `items` 冗余存下来，解析链式请求不需要遍历链路，也**不产生第二次上游往返**。`store=false` 则不落库，该 id 之后不可复用。
- **槽位粘性**：种子取整段历史里**第一条 user 消息**，与 `/v1/chat/completions` 同一算法 —— 同一会话无论走哪个接口都钉在同一上游账户。
- **请求映射**：`instructions`→system；`input`（字符串或条目数组）→ messages（`input_text` / `input_image` / `function_call` / `function_call_output` / `developer` 角色全支持）；`tools`（function）→ chat tools；`tool_choice`、`text.format`（json_schema / json_object）→ `response_format`；`max_output_tokens`→`max_tokens`；`temperature` / `top_p` / `parallel_tool_calls` / `user` 直传。托管工具（`web_search_preview` 等）没有 chat 等价物，静默丢弃。
- **流式**：逐条吐标准事件 `response.created → response.in_progress → response.output_item.added → response.content_part.added → response.output_text.delta / response.function_call_arguments.delta → …done → response.completed`（`length` 截断为 `response.incomplete`，上游报错为 `response.failed`），每条带 `sequence_number`。
- **租户隔离**：历史按网关 Key 的用户归属，别人的 `previous_response_id` / `id` 一律 400 / 404。
- **保留**：`history_keep_rows`（默认 20000 条）+ `history_ttl_secs`（默认 7 天）裁剪，`history_cache_size` 控制热缓存。
- **零拷贝**：请求体不建 `serde_json::Value` 树。`src/peek.rs` 用借用结构（`Cow` / `&RawValue`）取 model、首条 user 文本、video_id；`/v1/responses` 的翻译层同样全部借用，chat 请求直接从借用片段 `to_writer` 写出，`&RawValue` 的字符串按原文拷贝（跳过转义扫描）。32 MiB 带图请求只有两份大缓冲：入站 body + 出站 chat body。
- **图片去重**：历史里 ≥4 KiB 的 inline `data:` URL 按 sha256 落到 `data/blobs/`，条目只保留 `agnesproxy://blob/<sha>` —— 同图多轮不再重复存储/重编码（一条 5 轮带图对话从 ~40 MB 降到几百字节 + 1 份 blob）。对客户端透明：`GET /v1/responses/{id}` 与 `input_items` 仍返回原始 data URL，`/v1/chat/completions` 透传路径完全不受影响。
- **实测**（8 MiB base64 图，release）：旧路径 `Value` 解析 3.4ms + 深拷贝 1.5ms + 重序列化 5.5ms（真实链路 5 次拷贝）；新路径借用解析 3.0ms + 翻译并写出 9.0ms，且第 2 轮起历史只有 312 B（旧路径每轮都要重新解析/序列化 8 MiB）。

```bash
# 第一轮
curl http://127.0.0.1:8090/v1/responses -H "Authorization: Bearer sk-agnes-..."   -d '{"model":"agnes-3.0-flash","instructions":"简洁回答","input":"1+1=?"}'

# 第二轮只发新输入，历史由本地补齐
curl http://127.0.0.1:8090/v1/responses -H "Authorization: Bearer sk-agnes-..."   -d '{"model":"agnes-3.0-flash","previous_response_id":"resp_...","input":"再乘 10"}'
```

回归脚本：`python test_responses.py http://127.0.0.1:8090 <admin_token> <model>`（创建/续写/读回/删除/租户隔离/SSE 顺序共 26 项）。

## 运行

```bash
cp config.example.toml config.toml   # 只需 admin_token（也可省略它，改用环境变量）
cargo run --release
```

上游 Key **不写在配置文件里**：首次启动后打开控制台「上游密钥 → 添加」即可，入库即加密（ChaCha20-Poly1305），之后重启直接从库加载。可选的首次种子：`AGNES_PROXY_SLOTS="sk-a,sk-b"`（仅在槽位表为空时导入一次）。

或纯环境变量：

```bash
AGNES_PROXY_ADMIN_TOKEN=xxx AGNES_PROXY_SLOTS="sk-a,sk-b,sk-c" cargo run --release
```

PaaS（Render/Heroku/Fly 等）注入的 `PORT` 会被识别为 `0.0.0.0:$PORT`（`AGNES_PROXY_LISTEN` 优先）。

首次登录控制台：打开 `http://127.0.0.1:8090/`，用户名 `admin`，密码 = `config.admin_token`（或 `AGNES_PROXY_ADMIN_TOKEN` / `AGNES_PROXY_ADMIN_PASSWORD`；首次启动前两者都没有会直接报错退出，已有 admin 密码的库不受影响）。上游 Key 与网关 Key 全部在控制台管理，`config.toml` 里没有任何密钥。

```bash
curl http://127.0.0.1:8090/v1/chat/completions \
  -H "Authorization: Bearer sk-agnes-..." \
  -d '{"model":"agnes-3.0-flash","messages":[{"role":"user","content":"你好"}]}'
```

## Docker

镜像只含二进制 + `ca-certificates`，控制台前端在编译期 `include_str!` 进二进制，运行时不需要任何资源文件。

```bash
docker build -t agnes-proxy:latest .

docker run -d --name agnes-proxy \
  -p 8090:8090 \
  -e AGNES_PROXY_ADMIN_TOKEN=请改成强密码 \
  -v agnes-data:/data \
  agnes-proxy:latest
```

```bash
# 可选：显式提供主密钥（64 hex），否则首次启动自动生成 /data/master.key
openssl rand -hex 32        # 生成后写进 -e AGNES_PROXY_MASTER_KEY=...
```

| 容器内路径 | 内容 |
|---|---|
| `/data/agnes_proxy.db` | SQLite（WAL）：网关 Key、加密后的上游 Key、日志 |
| `/data/master.key` | 主密钥，`0600`，**丢了等于所有上游 Key 报废** |
| `/data/config.toml` | 可选；不存在则用默认值 + 环境变量 |

要点：

- 容器以 uid 10001 非 root 运行，`/data` 具名卷自动继承权限；**bind mount 需先 `chown 10001:10001`**。
- 镜像带 `/healthz`（不受 IP 封禁闸门与 admin 鉴权影响），`HEALTHCHECK` 直接用它；`docker stop` 走 SIGTERM → 优雅关闭。
- 上游 Key 只入库不落配置文件；迁移机器时同时搬 `/data/agnes_proxy.db` 与 `/data/master.key`，或改用 `AGNES_PROXY_MASTER_KEY` 注入同一把密钥。
- `docker-compose.yml` 为可选编排，`.env` 里给 `AGNES_PROXY_ADMIN_TOKEN` 即可 `docker compose up -d`。
- 构建期可用 `--build-arg CARGO_BUILD_JOBS=2` 限制编译并发（小内存机器）。

## 已知边界

- 每网关 Key 的 RPM 是固定 60s 窗口（非滑动窗口），窗口边界会有最多 2x 突发。
- 上游 Key 的额度（Credits）无法通过 API 查询，`exhausted` 只能靠 402/403-quota 响应触发或人工复位。
- 日志的 `latency_ms` 是 TTFB（响应头到达），流式总时长不在热路径统计。
- 客户端 `Accept-Encoding: gzip` 原样透传，网关不解压（省 CPU）；gzip 请求体无法解析出 hash 种子，退化为整包 hash（仍确定性）。
- 控制台无登录页（token 存 localStorage），建议仅内网/反代后面暴露。
- 402 不会自动探测恢复（探测要花额度）；由控制台复位或外部定时任务 `POST /admin/api/slots/{name}/reset`。
- **上游怪癖**：额度不足实际返回 `403 {"code":"insufficient_user_quota","message":"用户额度不足，剩余额度: ￥0.000000"}` 而非 402。网关按 body 里的 `code` 分类，否则会把好 key 误标成 `invalid`。
- 视频模型没有免费额度（文本/图片有体验价），未充值账户调 `/v1/videos` 会立即 403 额度不足；网关会照此标记槽位。
