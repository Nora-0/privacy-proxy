# Privacy Proxy 插件分享检查清单

## ✅ 已完成的清理工作

### 1. 包名清理
- [x] `package.json` 中已使用公开包名 `@openclaw/privacy-proxy`

### 2. 文档清理
- [x] 文档中的本机绝对路径已替换为通用路径，如 `/home/user`
- [x] 文档中的个人姓名已替换为团队或通用身份描述

## 🔍 隐私检查结果

### ✅ 安全检查通过

| 检查项 | 状态 | 说明 |
|--------|------|------|
| 用户名/真实姓名 | ✅ 通过 | 无个人信息 |
| 真实邮箱地址 | ✅ 通过 | 只有示例邮箱 |
| API Keys/密钥 | ✅ 通过 | 无真实凭证 |
| 手机号码 | ✅ 通过 | 无真实手机号 |
| 身份证号 | ✅ 通过 | 无真实身份证 |
| 银行卡号 | ✅ 通过 | 无真实银行卡 |

## 📦 可以分享的内容

### 核心文件
- ✅ `openclaw.plugin.json` - 插件配置
- ✅ `index.ts` - 插件入口
- ✅ `runtime/privacy.ts` - 核心逻辑
- ✅ `package.json` - 包配置（已清理）

### 测试文件
- ⚠️ `test-manual.md` - 测试脚本（包含示例数据，可分享）

### 文档文件
- ✅ 所有文档都在 `uamp-global-standard/08_Prompt_Library/02_OpenClaw/privacy-proxy-plugin/` 目录下
- ✅ 已清理所有隐私信息

## 🚫 不要分享的内容

- ❌ 配置文件 (`openclaw.json`)
- ❌ 会话数据 (`sessions/`)
- ❌ 日志文件 (`logs/`)
- ❌ 临时文件 (`tmp/`, `temp/`)

## 📋 分享建议

### 方式 1: 分享插件代码
```bash
# 只分享插件目录
tar -czf privacy-proxy.tar.gz extensions/privacy-proxy/
```

### 方式 2: 分享完整文档
```bash
# 分享文档目录
tar -czf privacy-proxy-docs.tar.gz uamp-global-standard/08_Prompt_Library/02_OpenClaw/privacy-proxy-plugin/
```

### 方式 3: 使用 Git
```bash
# 创建干净的 Git 仓库
git init privacy-proxy-clean
cp -r extensions/privacy-proxy/* privacy-proxy-clean/
cd privacy-proxy-clean
git add .
git commit -m "Add Privacy Proxy plugin"
```

## ⚠️ 重要提醒

1. **不要分享**:
   - `openclaw.json` 配置文件
   - 任何包含真实 API Key 的文件
   - 会话历史和日志
   - 开启 `debugToolRestore` 后产生的调试日志

2. **分享前检查**:
   ```bash
   # 确认没有遗漏的隐私信息
   grep -r "sk-\|api_key\|secret\|/Users/" extensions/privacy-proxy/
   ```

3. **测试环境**:
   - 在新环境中测试插件是否能正常工作
   - 确保文档中的配置示例正确

## ✅ 分享就绪

当前状态: **代码与文档可分享，运行数据不可分享**

当前目录中的插件代码和文档未发现真实凭据，可用于分享。
但配置文件、会话历史、运行日志，以及开启 `debugToolRestore` 后产生的调试日志，不应对外分享。

---

**检查日期**: 2026-03-24
**检查状态**: ✅ 通过
**安全等级**: 代码与文档可公开分享，运行数据需隔离
