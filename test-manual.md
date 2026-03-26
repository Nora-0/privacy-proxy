#!/bin/bash
# Privacy Proxy Plugin 测试脚本

echo "🔍 Privacy Proxy Plugin 测试"
echo "================================"
echo ""

# 检查 1: 插件文件完整性
echo "📁 检查插件文件..."
FILES=(
    "extensions/privacy-proxy/openclaw.plugin.json"
    "extensions/privacy-proxy/package.json"
    "extensions/privacy-proxy/index.ts"
    "extensions/privacy-proxy/runtime/privacy.ts"
)

for file in "${FILES[@]}"; do
    if [ -f "$file" ]; then
        echo "  ✅ $file"
    else
        echo "  ❌ $file (缺失)"
    fi
done

echo ""
echo "⚙️  插件配置状态..."
if grep -q '"privacy-proxy"' openclaw.json; then
    echo "  ✅ 插件已在配置中注册"

    # 检查是否启用
    if grep -A5 '"privacy-proxy"' openclaw.json | grep -q '"enabled": true'; then
        echo "  ✅ 插件已启用"
    else
        echo "  ⚠️  插件未启用"
    fi
else
    echo "  ❌ 插件未在配置中注册"
fi

echo ""
echo "🎯 测试建议："
echo "1. 重启 OpenClaw 网关以确保插件加载"
echo "2. 在对话中测试敏感信息过滤"
echo "3. 检查网关日志中的插件活动"
echo ""
echo "📝 测试用例："
echo "• 发送: '我的邮箱是 test@example.com'"
echo "• 发送: '我的 API Key 是 sk-test123456'"
echo "• 发送: '联系电话 13800138000'"
echo ""
echo "🔧 调试模式："
echo "   启动时添加: --log-level=debug"
echo "   查看日志中的 PII 替换信息"
echo ""
