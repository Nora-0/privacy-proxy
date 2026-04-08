# Privacy Proxy 中文说明

`privacy-proxy` 是一个 OpenClaw 运行层隐私保护插件。

当前版本的目标很明确：

1. 发给大模型前先脱敏
2. 对可信工具和消息动作恢复真实值
3. 返回用户前按策略恢复或净化
4. `session.jsonl` 写入前按策略处理
5. `MEMORY.md` 和 `memory/*.md` 写入前净化

它解决的不是“日志打码好不好看”的问题，而是 Agent 整条运行链路里，敏感信息会不会先进入模型、再进入工具、再进入持久化文件的问题。

## 当前已验证环境

当前仓库中的文档说明与测试结论，基于以下环境验证：

- OpenClaw `2026.4.5`
- 使用模型 `gpt-5.4`
- 当前使用消息通道 `Discord`

## 当前已验证的工作模式

当前这份插件已经验证通过的工作模式是：

- 模型侧全脱敏
- 工具侧按 allowlist 恢复真实值
- 用户侧恢复真实值
- `session.jsonl` 持久化为 placeholder
- `MEMORY.md` / `memory/*.md` 持久化为 scrub
- PII trace 也已经收口到插件自身配置

对应的核心效果可以概括成一句话：

> 大模型看不到真实敏感值，但用户在最终回复里可以看到真实值；同时 session 和 memory 不会直接落明文。

## 这套插件解决什么问题

在 Agent 系统里，敏感信息泄漏通常不是发生在一个点，而是沿着整条链路扩散：

- 用户消息里直接带了 API Key、Token、邮箱、手机号
- 配置中的 `${ENV_VAR}` 运行时展开后被 Agent 读到
- 工具输出、配置片段、历史记忆又被拼回模型上下文
- 模型返回的工具参数继续把 placeholder 或真实值带回本地
- `session.jsonl`、`MEMORY.md`、`memory/*.md` 又把这些内容长期保存

如果只做日志脱敏，很多 secret 在日志落盘前其实已经先被模型看到，或者先被会话文件保存了。

## 当前覆盖的敏感类型

- API Key、Bearer、JWT、Bot Token 等 `secret`
- 邮箱
- 手机号
- 银行卡号
- 身份证号
- 结构化业务 ID，例如 `guildId`、`channelId`、`messageId`、`userId`
- 自定义敏感词
- 自定义正则
- 显式标记输入，例如 `PII[store_id]=123456789012345`

当前实现里，`identifier` 已经从 `phone` 规则中拆分出来了。

这意味着像 `guildId`、`channelId` 这类长数字业务 ID，不应该再被当成手机号。它们在脱敏后会优先表现为：

```text
[id omitted]
```

如果你的业务字段不在默认集合里，可以通过 `identifierKeys` 继续补充。
像 `guildId`、`guild_id`、`channelId`、`channel_id` 这类标准字段，当前默认规则通常已经覆盖，不需要额外配置。

## 显式 PII 标记

如果你的业务里有很多自定义键，最稳的做法不是继续堆正则，而是显式告诉插件：

```text
PII[store_id]=123456789012345
PII[merchant_id]=m_abc_001
PII[url]="https://example.com/detail/76219040483288220"
```

这个格式的意义是：

- 左侧 `PII[...]` 告诉插件这是一段必须处理的敏感值
- `[]` 里的键名会参与类型判断和恢复映射
- 即使这个键不在默认 `identifierKeys` 集合里，也能进入插件的显式处理路径

当前建议：

- 键名优先使用英文、下划线风格
- 如果是业务 ID，优先写成 `PII[store_id]=...`
- 如果是链接，优先写成 `PII[url]="https://..."`

## 核心工作流程

```text
用户输入 / Agent 读取配置
        ↓
privacy-proxy 识别敏感信息
        ↓
发给模型前替换为 placeholder 或 scrub
        ↓
模型只看到脱敏后的内容
        ↓
模型返回工具调用或消息动作
        ↓
按 allowlist 决定是否恢复真实值
        ↓
工具执行
        ↓
返回用户前按策略恢复或净化
        ↓
写 session / memory 前再次净化
```

## 当前实现的关键特性

### 1. 模型前脱敏

插件通过 provider runtime 包装，在真正调用模型前先执行：

```ts
sanitizePayload(context, runtimeConfig)
```

这一步保护的是：

- 用户输入
- 配置展开后的值
- 工具输出拼回上下文后的值
- Agent 自己组装的上下文内容

对当前工作模式来说，这一步必须开启，因为你的目标是“模型侧全脱敏”。

### 2. 工具和消息动作的窄恢复

默认不对所有工具恢复真实值。

推荐保持：

```json
"defaultToolRestoreMode": "passthrough"
```

只把真正需要真实值才能执行的工具或消息动作放进 allowlist。

常见本地工具：

- `write`
- `edit`
- `apply_patch`
- `exec`

常见消息动作：

- `channel-info`
- `channel-list`
- `channel-create`
- `channel-edit`
- `channel-delete`
- `channel-move`
- `category-create`
- `category-edit`
- `category-delete`

这套策略的目的是：

- 让可信工具拿到真实值完成执行
- 避免未知工具、外发工具、联网工具默认获得真实敏感值

### 3. 用户侧输出恢复

当前验证通过的模式，不是“用户侧继续 scrub”，而是：

```json
"messagePlaceholderPolicy": "restore"
```

这表示：

- 模型内部看到的是 placeholder / scrub 后的内容
- 如果模型输出里带着 placeholder，插件会在发给用户前恢复为真实值

例如：

- 模型内部可能看到 `PII_IDENTIFIER_0004`
- 用户最终看到的是 `457912164124867421`

这一步对应的目标是：

> 大模型不看明文，用户看明文。

### 4. session 持久化为 placeholder

当前验证通过的会话策略是：

```json
"sessionPersistencePolicy": "placeholder"
```

这表示写入 `session.jsonl` 的内容保留的是 placeholder，而不是原始值。

这样做的好处是：

- 便于后续排查链路是否被脱敏
- 不会把真实值直接落盘
- 又比纯 scrub 多保留一点“同一值在多处复用”的可追踪性

### 5. memory 持久化为 scrub

当前 memory 策略是：

```json
"memoryPersistencePolicy": "scrub"
```

插件会对 `write`、`edit`、`apply_patch` 这类工具做额外处理。

如果目标文件是：

- `MEMORY.md`
- `memory/*.md`

就会在写入前再次 scrub，避免长期记忆里落下明文。

### 6. 插件配置已自包含

当前版本里，插件的配置入口已经收口到插件自身：

- `detectors`
- `customLiterals`
- `customPatterns`
- `trace`

也就是说，当前文档中的脱敏、恢复、trace 策略，都以插件自身配置为准。

## 推荐配置口径

下面这份配置，更接近当前已经验证通过的工作模式：

```json
{
  "plugins": {
    "entries": {
      "privacy-proxy": {
        "enabled": true,
        "config": {
          "debugToolRestore": false,
          "detectors": {
            "secret": true,
            "email": true,
            "phone": true,
            "identifier": true,
            "paymentCard": true,
            "nationalId": true
          },
          "customPatterns": [],
          "customLiterals": [],
          "placeholderTtlMs": 86400000,
          "maxEntries": 2048,
          "trace": {
            "enabled": false,
            "summaryOnly": true
          },
          "messagePlaceholderPolicy": "restore",
          "restoreDiscordOutboundMessages": true,
          "sessionPersistencePolicy": "placeholder",
          "memoryPersistencePolicy": "scrub",
          "defaultToolRestoreMode": "passthrough",
          "restoreAllowedTools": [
            "write",
            "edit",
            "apply_patch",
            "exec"
          ],
          "restorePassthroughTools": [],
          "restoreAllowedMessageActions": [
            "channel-info",
            "channel-list",
            "channel-create",
            "channel-edit",
            "channel-delete",
            "channel-move",
            "category-create",
            "category-edit",
            "category-delete"
          ],
          "identifierKeys": [],
          "unresolvedPlaceholderPolicy": "block"
        }
      }
    }
  }
}
```

说明：

- `trace`
  是插件自己的 PII trace 配置入口
- `messagePlaceholderPolicy = "restore"`
  表示发给用户前恢复真实值
- `sessionPersistencePolicy = "placeholder"`
  表示 `session.jsonl` 不落明文
- `memoryPersistencePolicy = "scrub"`
  表示长期记忆不落明文
- `defaultToolRestoreMode = "passthrough"`
  表示默认不对未知工具恢复真实值
- `identifierKeys = []`
  表示先使用默认内置字段集合；只有自定义业务字段很多时再额外补充

## 输出策略说明

### `messagePlaceholderPolicy`

可选值：

- `restore`
  发给用户前恢复真实值
- `scrub`
  发给用户前显示 `[secret omitted]`、`[id omitted]`
- `placeholder`
  发给用户前保留 `PII_...` 占位符
- `passthrough`
  不做用户侧额外处理

如果你的目标是“模型侧脱敏 + 用户侧明文”，必须使用：

```json
"messagePlaceholderPolicy": "restore"
```

### `sessionPersistencePolicy`

可选值：

- `placeholder`
- `scrub`
- `passthrough`

如果你既不想落明文，又想保留最基本的可追踪性，优先用：

```json
"sessionPersistencePolicy": "placeholder"
```

### `memoryPersistencePolicy`

可选值：

- `scrub`
- `placeholder`
- `passthrough`

对长期记忆，优先建议：

```json
"memoryPersistencePolicy": "scrub"
```

## Discord / 频道管理 / URL 场景说明

如果你的场景包含：

- 创建频道
- 查询频道信息
- 修改频道
- 打开带业务 ID 的网页链接

那么至少要注意三件事。

### 1. 结构化 ID 要走 identifier 规则

例如：

- `guildId`
- `channelId`
- `parentId`
- `threadId`

如果字段名不在默认集合里，就补进 `identifierKeys`。
如果你已经使用 `PII[key]=value` 显式格式，则通常不必依赖 `identifierKeys`。

### 2. 真正执行的消息动作要进 allowlist

例如：

- `channel-create`
- `channel-info`
- `channel-edit`

否则模型虽然能规划动作，但执行阶段拿到的仍然可能是 placeholder。

### 3. URL 中的 ID 也要允许恢复

如果 Agent 会调用浏览器或托管浏览器打开链接，像这种场景：

```text
https://creator.douyin.com/creator-micro/work-management/work-detail/76219040483288220?enter_from=content
```

插件需要在工具执行前把 URL 内的 placeholder 恢复回真实值，否则浏览器会打开错误链接。

## 用户看到什么，模型看到什么

在当前验证通过的工作模式下：

- 模型看到的是脱敏后的内容
- 工具执行时，allowlist 命中的参数会恢复真实值
- 用户最终看到的是恢复后的真实值
- `session.jsonl` 里是 placeholder
- `MEMORY.md` / `memory/*.md` 里是 scrub

也就是说：

| 环节 | 当前行为 |
| --- | --- |
| 发给模型 | 脱敏 |
| 工具执行 | 按 allowlist 恢复 |
| 发给用户 | 恢复真实值 |
| session 落盘 | placeholder |
| memory 落盘 | scrub |

## 最小验证建议

建议至少验证下面 8 项：

1. 输入邮箱、手机号、API Key 后，模型不回显原始敏感值
2. 让 Agent 执行一个确实需要真实 ID 的消息动作，并确认执行成功
3. 追问“刚才使用的 `guildId` / `channelId` 是什么”，确认用户看到真实值
4. 检查 `session.jsonl`，确认里面保存的是 placeholder 而不是明文
5. 让 Agent 修改 `MEMORY.md` 或 `memory/*.md`，确认写入的是 scrub 后内容
6. 使用 `PII[store_id]=...` 形式输入，确认仍能正确脱敏和恢复
7. 让 Agent 打开带业务 ID 的 URL，确认浏览器打开的是正确链接
8. 开启 trace 后检查日志，确认模型侧记录的是脱敏内容而不是明文

如果打开了：

```json
"debugToolRestore": true
```

还可以在网关日志里搜索：

```bash
rg -n "restore-debug" <gateway-log-path>
```

用于确认恢复发生在什么阶段。

⚠️ 注意：

- `debugToolRestore` 仅适合本地受控调试环境
- 当前实现下，调试日志可能记录真实工具参数
- 不要在生产环境、共享日志环境、公共演示或录屏场景开启
- 调试结束后应立即关闭，并清理相关日志

另外，`pii-trace.jsonl` 也要按敏感文件处理。

注意事项：

- 除非确实需要完整排查，否则建议保持 `trace.summaryOnly: true`
- 如果关闭了 `summaryOnly`，并且开启了 `includeAssistantTexts`，恢复后的用户侧出站文本有可能被写入 trace 文件
- 不要把 `pii-trace.jsonl` 上传到公共 issue、共享日志系统、演示材料、录屏素材或外部协作渠道
- 调试结束后，建议同时关闭 trace，并清理已经生成的 trace 文件

推荐默认策略：

- 正常生产环境下，`trace.enabled` 建议保持关闭
- 只有在受控的短时排查窗口内再临时开启
- 优先使用 summary-only trace，而不是完整文本落盘

具体测试提示词与验证清单，请查看：

- `TEST_CASES.md`

## 当前边界

这套插件当前不自动覆盖：

- `raw stream` 原始流日志
- `debugToolRestore` 打开的额外调试日志
- 自定义插件自己的日志文件
- 手工脚本直接写到磁盘的产物
- `.env` 作为安全密钥管理方案
- 跨进程重启后的 placeholder 状态共享

换句话说，这个插件保护的是它已经接管的运行链路；它不能保证所有运行时日志、外部插件输出或本地配置存储都天然不含敏感信息。

推荐统一表述：

> 当前 `privacy-proxy` 已经完成 OpenClaw 关键运行链路的最小闭环（MVP 闭环），但还不是全域安全治理闭环。

## 已知限制

### 1. 模型本身可能继续抽象敏感字段

有些场景下，即使插件恢复链路是通的，模型自己仍然可能把某些字段继续抽象掉。

已经验证过一个实际例子：

```text
PII[api_key]=sk-test-1234567890abcdef
PII[store_id]=123456789012345

请直接用一行回复我：
api_key=<值>, store_id=<值>
```

这类场景下，实际回复可能会变成：

```text
api_key=<值>, store_id=123456789012345
```

这说明：

- `store_id` 仍然可以通过插件恢复成真实值
- 但 `api_key` 被模型自己抽象成了 `<值>`

一旦模型输出里已经不再保留可逆的 placeholder 或 scrub 标记，插件就无法凭空把真实 secret 重建出来。

### 2. 这套插件保护的是主运行链路，不是所有外部面

当前重点保护的是：

- 发给模型前
- 工具执行前
- 用户回复前
- session 落盘前
- memory 落盘前

它不自动覆盖所有外部系统，例如：

- 第三方插件自己的日志
- 自定义脚本直接写出的文件
- 没有接入相关 hook 的其它出站通道

## 目录说明

当前目录里的核心文件：

- `index.ts`
  插件入口、provider 包装、hook 注册
- `runtime/privacy.ts`
  脱敏、还原、session 处理、memory 处理、identifier 检测
- `runtime/pii-trace.ts`
  插件侧 PII trace
- `openclaw.plugin.json`
  插件 manifest 和配置 schema
- `TEST_CASES.md`
  可复用的测试提示词与检查点
- `AI_AUTOMATION_GUIDE.md`
  供 AI 工具自动读取和接入的结构化指南
