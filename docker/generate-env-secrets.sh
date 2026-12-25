#!/usr/bin/env bash
# =============================================================================
# tymo-app Docker 部署密钥一键生成脚本
#
# 生成并写入以下三项：
#   1. AUTH_JWT_SECRET        —— HS512 JWT 签名密钥（64 字节随机数，十六进制 128 字符）
#   2. AUTH_CRYPTO_AES_KEY    —— AES-256-GCM 敏感数据加密密钥（随机 32 字节，Base64）
#   3. AUTH_APPLE_PRIVATE_KEY —— Apple client_secret ES256 私钥（单行 PEM，\n 转义）
#
# 用法：
#   ./generate-env-secrets.sh                        # 生成本地测试用 Apple 私钥并写入 tymo-app.env
#   ./generate-env-secrets.sh --apple-key AuthKey_XXXX.p8   # 使用 Apple 后台下载的真实 .p8 私钥
#   ./generate-env-secrets.sh --force                # 覆盖已存在的密钥（会先备份原 env 文件）
#   ./generate-env-secrets.sh --env-file /path/to/tymo-app.env
#
# 注意：
#   - 本脚本生成的 Apple 私钥仅用于本地/测试环境联调（配合 mock_oauth）；生产环境请在
#     Apple Developer 后台创建 Sign in with Apple Key 并下载 .p8，再用 --apple-key 传入。
#   - 更换 AUTH_JWT_SECRET 立即使已签发 accessToken 全部失效；更换 AUTH_CRYPTO_AES_KEY
#     会使已保存的 apple_refresh_token 密文无法解密，生产环境务必妥善保管。
# =============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ENV_FILE="$SCRIPT_DIR/tymo-app.env"
EXAMPLE_FILE="$SCRIPT_DIR/tymo-app.env.example"
APPLE_KEY_FILE=""
FORCE=0

while [ $# -gt 0 ]; do
    case "$1" in
        --env-file)
            [ $# -ge 2 ] || { echo "缺少 --env-file 参数" >&2; exit 1; }
            ENV_FILE="$2"; shift 2 ;;
        --apple-key)
            [ $# -ge 2 ] || { echo "缺少 --apple-key 参数" >&2; exit 1; }
            APPLE_KEY_FILE="$2"; shift 2 ;;
        --force)
            FORCE=1; shift ;;
        -h|--help)
            sed -n '2,22p' "$0"; exit 0 ;;
        *)
            echo "未知参数: $1（使用 --help 查看用法）" >&2; exit 1 ;;
    esac
done

command -v openssl >/dev/null 2>&1 || { echo "未找到 openssl，请在 Git Bash 或安装 OpenSSL 后重试" >&2; exit 1; }

# 1) 目标 env 文件不存在时，从模板复制
if [ ! -f "$ENV_FILE" ]; then
    if [ -f "$EXAMPLE_FILE" ]; then
        cp "$EXAMPLE_FILE" "$ENV_FILE"
        echo "已从模板创建: $ENV_FILE"
    else
        echo "目标文件不存在且未找到模板: $ENV_FILE" >&2; exit 1
    fi
fi

# 读取当前值，避免无意覆盖已有密钥
current_value() {
    awk -v key="$1" 'index($0, key "=") == 1 { sub("^[^=]*=", ""); print; exit }' "$ENV_FILE"
}

EXISTING_JWT="$(current_value AUTH_JWT_SECRET)"
EXISTING_AES="$(current_value AUTH_CRYPTO_AES_KEY)"
EXISTING_APPLE="$(current_value AUTH_APPLE_PRIVATE_KEY)"

if [ "$FORCE" -ne 1 ] && { [ -n "$EXISTING_JWT" ] || [ -n "$EXISTING_AES" ] || [ -n "$EXISTING_APPLE" ]; }; then
    echo "检测到 $ENV_FILE 中已存在密钥，为防误覆盖已终止。确认要重新生成请加 --force（会先备份原文件）。" >&2
    exit 1
fi

# 2) 生成 JWT HS512 密钥（64 字节 → 128 个十六进制字符）
JWT_SECRET="$(openssl rand -hex 64)"

# 3) 生成 AES-256 密钥（32 字节 → Base64 44 字符）
AES_KEY="$(openssl rand -base64 32 | tr -d '\r\n')"

# 4) Apple ES256 私钥：优先使用传入的 .p8，否则现场生成 EC P-256（仅供本地/测试）
if [ -n "$APPLE_KEY_FILE" ]; then
    [ -f "$APPLE_KEY_FILE" ] || { echo "找不到 Apple 私钥文件: $APPLE_KEY_FILE" >&2; exit 1; }
    APPLE_PEM="$(cat "$APPLE_KEY_FILE")"
else
    APPLE_PEM="$(openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 2>/dev/null)"
    echo "提示: 未传入 --apple-key，已生成仅供本地/测试联调的 EC P-256 私钥；生产环境请改用 Apple 后台下载的 .p8。"
fi
# 转成单行 PEM（换行用字面量 \n 表示），适配 docker env_file
APPLE_SINGLE="$(printf '%s\n' "$APPLE_PEM" | sed '/^[[:space:]]*$/d' \
    | awk 'BEGIN{ORS=""} {if (NR > 1) printf "\\n"; printf "%s", $0}')"

# 5) 写回 env 文件（先备份）
BACKUP="${ENV_FILE}.bak.$(date +%Y%m%d%H%M%S)"
cp "$ENV_FILE" "$BACKUP"

export JWT_SECRET AES_KEY APPLE_SINGLE
awk '
    index($0, "AUTH_JWT_SECRET=") == 1          { print "AUTH_JWT_SECRET=" ENVIRON["JWT_SECRET"]; next }
    index($0, "AUTH_CRYPTO_AES_KEY=") == 1      { print "AUTH_CRYPTO_AES_KEY=" ENVIRON["AES_KEY"]; next }
    index($0, "AUTH_APPLE_PRIVATE_KEY=") == 1   { print "AUTH_APPLE_PRIVATE_KEY=" ENVIRON["APPLE_SINGLE"]; next }
    { print }
' "$ENV_FILE" > "${ENV_FILE}.tmp"
mv "${ENV_FILE}.tmp" "$ENV_FILE"

# 6) 输出结果摘要（仅本地使用；请勿将输出粘贴到公开渠道）
echo ""
echo "已写入: $ENV_FILE（原文件备份: $BACKUP）"
echo "  AUTH_JWT_SECRET      = ${JWT_SECRET:0:8}...（共 ${#JWT_SECRET} 字符）"
echo "  AUTH_CRYPTO_AES_KEY  = ${AES_KEY:0:6}...（共 ${#AES_KEY} 字符）"
echo "  AUTH_APPLE_PRIVATE_KEY = ${APPLE_SINGLE:0:30}...（单行 PEM，已转义换行）"
echo ""
echo "其余项（AUTH_GOOGLE_ALLOWED_AUDIENCES、AUTH_APPLE_BUNDLE_ID、AUTH_APPLE_TEAM_ID、AUTH_APPLE_KEY_ID 等）请手动填写。"
