# Privacy Proxy 中文说明

`privacy-proxy` 是一个 OpenClaw 运行层隐私保护插件。

它的目标不是“把日志打码做得更好看”，而是把保护点前移到真正关键的数据链路上：

1. 发给模型之前先脱敏
2. 对允许的本地工具或消息动作恢复真实值
3. 返回用户前再次 scrub
4. `session.jsonl` 写入前 scrub
5. `MEMORY.md` 和 `memory/*.md` 写入前 scrub

当前版本已经完成 **OpenClaw 关键运行链路的最小闭环（MVP 闭环）**，但它不是全域安全治理产品。`raw stream`、第三方插件日志、自定义脚本输出、`.env` 存储等问题仍需单独处理。

## 这套插件解决什么问题

在 Agent 系统里，敏感信息的泄漏通常不是只发生在一个点，而是沿着整条链路扩散：

- 用户消息里直接带了 API Key、Token、邮箱、手机号
- 配置中的 `${ENV_VAR}` 在运行时展开后被 Agent 读到
- 工具输出、配置片段、历史记忆又被拼进模型上下文
- 模型返回的工具参数继续把 placeholder 或真实值传回本地
- `session.jsonl`、`MEMORY.md`、`memory/*.md` 又把这些内容长期保存

如果只做日志脱敏，很多 secret 其实已经先被模型看到了，或者先被落盘了。

## 当前覆盖的敏感类型

- API Key、Bearer、JWT、Bot Token 等 `secret`
- 邮箱
- 手机号
- 银行卡号
- 身份证号
- 结构化业务 ID，例如 `guildId`、`channelId`、`messageId`、`userId`
- 自定义敏感词
- 自定义正则

这次实现里，一个很关键的点是：`identifier` 已经从 `phone` 规则中拆分出来了。

这意味着像 `guildId` 这类长数字业务 ID，不应该再被解释成手机号；在用户侧和持久化内容里，它应该表现为：

```text
[id omitted]
```

如果你的业务字段不在默认集合里，可以通过 `identifierKeys` 继续补充。

## 核心工作流程

```text
用户输入 / Agent 读取配置
        ↓
privacy-proxy 识别敏感信息
        ↓
发给模型前替换或抹除
        ↓
模型只看到脱敏后的内容
        ↓
模型返回工具调用或消息动作
        ↓
按 allowlist 决定是否恢复真实值
        ↓
工具执行
        ↓
返回用户前再次 scrub
        ↓
写 session / memory 前再次 scrub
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

### 2. 窄恢复策略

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

### 3. 用户可见输出 scrub

内部 placeholder 不应该直接暴露给用户，所以插件会在返回用户前再次做 scrub。

因此用户看到的应该是：

- `[secret omitted]`
- `[email omitted]`
- `[phone omitted]`
- `[id omitted]`

而不是：

- `PII_SECRET_0001`
- `PII_EMAIL_0001`
- `PII_IDENTIFIER_0001`

### 4. session 持久化 scrub

插件会在 `before_message_write` 阶段处理消息，确保写入 `session.jsonl` 的内容已经是 scrub 后的结果。

### 5. memory 持久化 scrub

插件会对 `write`、`edit`、`apply_patch` 这类工具做额外处理。

如果目标文件是：

- `MEMORY.md`
- `memory/*.md`

就会在写入前再次 scrub，避免长期记忆里落明文。

## 推荐配置口径

如果你希望让插件成为当前主运行层脱敏方案，推荐：

```json
{
  "privacy": {
    "pii": {
      "enabled": false
    }
  },
  "plugins": {
    "entries": {
      "privacy-proxy": {
        "enabled": true,
        "config": {
          "debugToolRestore": false,
          "inheritPrivacyPii": true,
          "messagePlaceholderPolicy": "scrub",
          "sessionPersistencePolicy": "scrub",
          "memoryPersistencePolicy": "scrub",
          "defaultToolRestoreMode": "passthrough",
          "restoreAllowedTools": [
            "write",
            "edit",
            "apply_patch"
          ],
          "restoreAllowedMessageActions": [],
          "identifierKeys": [],
          "unresolvedPlaceholderPolicy": "block"
        }
      }
    }
  }
}
```

说明：

- `privacy.pii.enabled = false`
  代表源码层内置 PII 不作为当前主运行层脱敏路径
- `privacy-proxy.enabled = true`
  代表当前运行链路主要由插件负责

这样更利于调试、分享和归因。

## Discord / 频道管理场景建议

如果你的场景需要创建频道、读取频道列表、编辑频道等动作，推荐补充：

```json
{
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
  "identifierKeys": [
    "guildId",
    "channelId",
    "categoryId",
    "parentId",
    "threadId",
    "messageId",
    "userId",
    "roleId"
  ]
}
```

这样可以实现一个很关键的效果：

- 执行时工具拿到真实 `guildId`
- 追问“刚才用了哪个 guildId”时，用户看到的是 `[id omitted]`
- `session.jsonl` 和 memory 文件里也不会落下真实 `guildId`

## 最小验证建议

建议至少验证下面 6 项：

1. 混合敏感信息输入后，模型回复不回显原始值
2. 用户侧回复不出现 `PII_...` placeholder
3. 一个确实需要真实 ID 的消息动作可以成功执行
4. 追问 `guildId` 时，回复显示 `[id omitted]`
5. `session.jsonl` 中搜不到原始敏感值
6. `MEMORY.md` / `memory/*.md` 中搜不到原始敏感值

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
- 当前实现下，调试日志可能记录 `message` 工具参数中的真实字段值，例如 `query`、`name`、`userId`、`guildId`、`channelId`
- 不要在生产环境、共享日志环境、公共演示或录屏场景开启
- 调试结束后应立即关闭，并清理相关日志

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

## 目录说明

当前目录里的核心文件：

- `index.ts`
  插件入口、provider 包装、hook 注册
- `runtime/privacy.ts`
  脱敏、还原、session scrub、memory scrub、identifier 检测
- `openclaw.plugin.json`
  插件 manifest 和配置 schema
- `test-manual.md`
  最短手工验证说明
- `SHARE_CHECKLIST.md`
  对外分享前的检查清单

如果你希望把这个仓库对外发布，推荐同时准备：

- 英文 README
- 中文 README
- AI 自动化接入指南
- 手工测试说明

这样更适合 GitHub 分享和复用。
