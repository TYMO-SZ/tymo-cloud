# TYMO APP 接口文档（V1.0 设计稿 · 一期登录与账号体系）

> 日期：2026-12-23　|　依据：`TYMO_APP_PRD V1.0.xlsx` + 当前 `TYMO-Cloud 3.6.9` 实际代码
> 配套表结构：`sql/tymo_app_20261224.sql`
> 状态：**历史设计稿（已过期，仅作背景参考）** — 实际实现与该稿存在较大差异（路径前缀 `/api/v1/auth/**`、错误码 `AUTH-1001~1017`、OAuth 改为 App 原生 SDK、已移除独立注册与邮箱密码登录，改为邮箱验证码登录即自动注册）。以 `D:\codingPlan\001-app-login\design\TYMO_APP_C端登录模块设计文档.md`（v1.3）与 `tymo-modules/tymo-app` 代码为准。

---

## 1. 范围与一期目标

PRD 明确要求：

| PRD 条款 | 原文要点 | 一期落地 |
|---|---|---|
| 一期登录方式 | 邮箱登录、苹果账号登录、谷歌账号登录三种 | 本文第 4 节全部接口 |
| 游客模式 | 无游客模式，必须需要注册 | 所有业务接口强制鉴权，无匿名态 |
| 登录态拦截 | 上传照片入口、我的工具绑定、AI 问答必须登录才能使用 | 第 6 节鉴权矩阵 |
| 隐私同意 | 默认需要同意后可使用 | 注册必传 `privacyVersion` + 同意记录表 |
| 账号注销 | 账号注销后，用户数据流程在云端（待定） | 预留软删除 + 数据清理策略接口 |
| 开发者主体 | 美国 / 香港（待确认） | 影响 Google OAuth Client ID 与 Apple Team/Services ID |

**本期不包含**：AI 造型分析（ChatGPT）、照片上传与留存策略定稿、教程/视频版权元数据定稿、评价审核规则定稿。第 8 节给出对齐的表与接口路径占位，方便明天建表一次到位。

---

## 2. 后端落点与网关变更

### 2.1 新增模块

在 `D:\IdeaProjects\TYMO-Cloud` 新增 `tymo-app`（端口 **9204**），与 `tymo-system` 同级注册 Nacos；`tymo-modules/pom.xml` 增加 `<module>tymo-app</module>`，`bin/run-modules-app.bat` 与 `docker/copy.sh`、`docker-compose.yml` 同步补充（部署阶段做，明天本地开发可先只跑 jar）。

**关键设计约束（已核对现有代码）**：

- 网关 `AuthFilter` 对**所有非白名单**请求做三件事：① 解析 JWT（HS512，`JwtUtils`）；② 用 `claims.user_key` 查 Redis 键 `login_tokens:{user_key}` 是否存在；③ 校验 `user_id`、`user_name` 非空后写入下游 Header。
- 因此 App 登录**必须沿用现有 `JwtUtils.createToken()` 与 `CacheConstants.LOGIN_TOKEN_KEY = "login_tokens:"`**，不能另起 Redis 前缀，否则网关会统一返回 401。
- App 登录态使用独立的 `AppLoginUser`（不复用 `LoginUser`，避免塞入 `SysUser` 与后台权限角色），实现 `Serializable`，字段含 `token / userid / username / appUserId / loginType / loginTime / expireTime / ipaddr / deviceOs`。JWT claims 仍放 `user_key`、`user_id`（App 用户 ID）、`user_name`（邮箱或 `userNo`，**不可为空**）。
- 后台 `sys_user` 与 App `app_user` **完全分离**：后台管理员不等于 App 用户；后台首页的「注册用户 / DAU / 照片上传 / AI 分析」四个指标从 `app_user`、`app_auth_log`、`app_photo`、`app_ai_session` 聚合。

### 2.2 Nacos 配置变更（`ry-config` 的 `tymo-gateway-dev.yml`）

```yaml
spring:
  cloud:
    gateway:
      routes:
        # 新增 App 业务路由（放在 tymo-auth 之后、tymo-system 之前）
        - id: tymo-app
          uri: lb://tymo-app
          predicates:
            - Path=/app/**
          filters:
            - StripPrefix=1

security:
  ignore:
    whites:
      - /auth/logout
      - /auth/login
      - /auth/register
      - /app/auth/email/code
      - /app/auth/email/register
      - /app/auth/email/login
      - /app/auth/google
      - /app/auth/apple
      - /app/auth/privacy/policy
      - /*/v2/api-docs
      - /*/v3/api-docs
      - /csrf
```

> 注意：`tymo-gateway-dev.yml` 中 `ValidateCodeFilter` 只挂在 `/auth/**` 路由上，App 路由不挂图形验证码；邮箱验证码由 `tymo-app` 自己校验。

新增 `tymo-app-dev.yml`（存 `ry-config`）：

```yaml
spring:
  data:
    redis:
      host: localhost
      port: 6379
      password:
tymo:
  app:
    secret-key: <与 TokenConstants.SECRET 一致（复用同一 JWT 密钥）>
    email-code-ttl-seconds: 300
    email-code-resend-seconds: 60
    email-code-max-verify-tries: 5
    email-code-lock-minutes: 10
    google:
      client-ids:
        ios: <Google iOS Client ID>
        android: <Google Android Client ID>
        web: <Google Web Client ID>
    apple:
      team-id: <Apple Team ID>
      services-id: <Apple Services ID / aud>
      key-id: <Apple Key ID>
      private-key-path: <AuthKey_XXXX.p8 路径>
    ses:
      from: no-reply@tymobeauty.com
      region: us-east-1
```

---

## 3. 通用约定

| 项 | 约定 |
|---|---|
| 网关前缀 | 客户端请求 `http://<host>/app/...`；网关 `StripPrefix=1` 后转发到 `tymo-app` 的 `/...` |
| 认证头 | `Authorization: Bearer <access_token>`（兼容若依 `TokenConstants.PREFIX`） |
| 语言头 | `Accept-Language: en-US`（首发单英语）或 `zh-CN`（测试版）；错误文案按此返回 |
| 客户端头 | `X-App-Version`、`X-Device-Os`（IOS/ANDROID）、`X-Device-Model`、`X-Device-Id` |
| 响应体 | 沿用 `com.tymo.common.core.domain.R<T>`：`{"code":200,"msg":"success","data":{...}}` |
| 状态码 | 200 成功；401 未登录/Token 失效（网关统一）；400/500 业务错误（详见第 9 节） |
| 时间格式 | `yyyy-MM-dd HH:mm:ss`（UTC），JSON 中时间戳字段统一毫秒 Long |
| 幂等 | 注册、发码、绑定、注销要求带 `X-Idempotency-Key`，Redis 缓存 300 秒 |
| 密码 | BCrypt（`SecurityUtils.encryptPassword`），长度 8~64，至少含字母+数字 |
| 邮箱 | 统一转小写、去首尾空格；`email` 作为唯一登录标识 |

---

## 4. 认证与账号接口（一期必做）

### 4.1 查询隐私政策版本

`GET /app/auth/privacy/policy`　**白名单**

| 响应字段 | 类型 | 说明 |
|---|---|---|
| version | String | 当前隐私政策版本，如 `v1.0` |
| contentUrl | String | 政策全文地址（待定） |
| required | Boolean | 是否必须同意，PRD 为 `true` |

### 4.2 发送邮箱验证码

`POST /app/auth/email/code`　**白名单**

```json
{ "email": "user@example.com", "scene": "REGISTER" }
```

| 字段 | 必填 | 说明 |
|---|---|---|
| email | 是 | 合法邮箱，统一小写 |
| scene | 是 | `REGISTER` / `LOGIN_BY_CODE` / `RESET_PASSWORD`（一期先实现 `REGISTER`） |

**规则**：
- 60 秒内重复发送返回 `429 EMAIL_CODE_TOO_FREQUENT`，不重发。
- Redis Key：`app:mail_code:{scene}:{email}`，值存 BCrypt/哈希后的 6 位数字码，TTL 300 秒；明文码不下库、不写日志。
- 日发送上限 10 封/邮箱、100 封/IP，超限返回 `429 EMAIL_RATE_LIMIT`。
- 发送通道：AWS SES（`us-east-1`）；失败返回 `500 EMAIL_SEND_FAILED`。
- 写 `app_email_send_log` 审计（邮箱、场景、IP、发送结果、时间）。

### 4.3 邮箱注册

`POST /app/auth/email/register`　**白名单**

```json
{
  "email": "user@example.com",
  "password": "Tymo@2026",
  "code": "123456",
  "privacyVersion": "v1.0",
  "privacyAgreed": true,
  "nickName": "Amy"
}
```

| 字段 | 必填 | 说明 |
|---|---|---|
| email | 是 | 唯一，已存在返回 `409 EMAIL_ALREADY_REGISTERED` |
| password | 是 | 8~64 位，字母+数字 |
| code | 是 | 4.2 发送的验证码；错 5 次锁定该邮箱 10 分钟 |
| privacyVersion | 是 | 必须与当前政策版本一致 |
| privacyAgreed | 是 | 必须为 `true` |
| nickName | 否 | 默认取邮箱前缀 |

**处理**：校验验证码 → 创建 `app_user`（`register_source=EMAIL`，`status=0`）→ 写 `app_consent_log`（AGREE）→ 写 `app_auth_log`（REGISTER）→ **直接签发 Token 返回**（无游客模式，注册即登录）。

### 4.4 邮箱密码登录

`POST /app/auth/email/login`　**白名单**

```json
{ "email": "user@example.com", "password": "Tymo@2026" }
```

**规则**：BCrypt 校验；连续 5 次密码错误锁定账号 10 分钟（Redis `app:login_fail:{email}`）；账号 `del_flag=1` 返回 `403 ACCOUNT_DELETED`，`status=1` 返回 `403 ACCOUNT_DISABLED`。

### 4.5 Google 登录 / 注册

`POST /app/auth/google`　**白名单**

```json
{
  "idToken": "<Google ID Token JWT>",
  "clientType": "IOS",
  "privacyVersion": "v1.0",
  "privacyAgreed": true
}
```

| 字段 | 必填 | 说明 |
|---|---|---|
| idToken | 是 | 客户端通过 Google Sign-In 获取的 ID Token（**不是 access_token**） |
| clientType | 是 | `IOS` / `ANDROID` / `WEB`，用于匹配对应 `aud` |
| privacyVersion / privacyAgreed | 首登必填 | 新用户注册时必须同意隐私政策 |

**验签规则（后端必须严格实现）**：
1. 从 `https://www.googleapis.com/oauth2/v3/certs` 拉取 JWKS（本地缓存 6~24h，支持kid轮换）。
2. 校验签名（RS256）、`iss ∈ {"https://accounts.google.com", "accounts.google.com"}`、`aud == tymo.app.google.client-ids.{clientType}`、`exp` 未过期、`email_verified == true`、`sub` 非空。
3. 以 `provider=GOOGLE, provider_user_id=sub` 查 `app_user_oauth`：
   - **命中** → 查关联 `app_user`，校验状态，签 Token。
   - **未命中且 email 未注册** → 创建 `app_user`（`register_source=GOOGLE`）+ `app_user_oauth` + 同意记录 + 登录日志，签 Token。
   - **未命中但 email 已存在** → **拒绝自动合并**，返回 `409 ACCOUNT_CONFLICT_NEED_BIND`；要求 App 先走邮箱登录，再在「已登录态」下调用 4.9 绑定 Google，防止账号劫持。

### 4.6 Apple 登录 / 注册

`POST /app/auth/apple`　**白名单**

```json
{
  "identityToken": "<Apple identityToken JWT>",
  "authorizationCode": "<首次授权返回的 code，可空>",
  "user": { "email": "user@privaterelay.appleid.com", "name": { "firstName": "Amy", "lastName": "Lee" } },
  "privacyVersion": "v1.0",
  "privacyAgreed": true
}
```

**验签规则（后端必须严格实现）**：
1. 从 `https://appleid.apple.com/auth/keys` 拉取 JWKS（缓存并支持 kid 轮换）。
2. 校验签名（RS256）、`iss == "https://appleid.apple.com"`、`aud == tymo.app.apple.services-id`、`exp` 未过期、`sub` 非空、`nonce` 若客户端传入则需与会话 nonce 一致。
3. 仅**首次授权**会返回 `user.email`（可能是 Apple 隐私中继地址）；后续登录只有 `identityToken` + `sub`，因此必须把 `sub` 与 email 落 `app_user_oauth`。
4. 首次授权拿到 `authorizationCode` 时，后端用ES256（Team ID / Key ID / `.p8` 私钥）向 `https://appleid.apple.com/auth/token` 换取 `refresh_token`，**加密后存入 `app_user_oauth.apple_refresh_token`**，供账号注销时调用 `https://appleid.apple.com/auth/revoke`。
5. 账号合并策略同 4.5（命中绑定→登录；未命中且 email 不存在→注册；email 已存在→拒绝自动合并）。

### 4.7 刷新令牌

`POST /app/auth/refresh`　**需登录**

沿用 `TokenService.refreshToken(AppLoginUser)` 与网关自动续期（`CacheConstants.REFRESH_TIME = 120` 分钟阈值，`EXPIRATION = 720` 分钟有效期）。返回 `{"expires_in": 43200}`。

### 4.8 退出登录

`POST /app/auth/logout`　**需登录**

删除 `login_tokens:{user_key}`，写 `app_auth_log`（LOGOUT）。不撤销 Google/Apple 第三方会话。

### 4.9 绑定 / 解绑第三方账号

| 接口 | 鉴权 | 说明 |
|---|---|---|
| `GET /app/auth/bindings` | 需登录 | 返回已绑定的 `provider`（EMAIL/GOOGLE/APPLE）、`providerEmail`、`bindTime` |
| `POST /app/auth/bindings` | 需登录 | Body：`{"provider":"GOOGLE"\|"APPLE","idToken":"..."}`；后端验签后检查该 `provider_user_id` 未被其他账号绑定，再写入 `app_user_oauth` |
| `DELETE /app/auth/bindings/{provider}` | 需登录 | 至少保留一种可用登录方式；解绑 APPLE 时同时清空 `apple_refresh_token` |

### 4.10 账号注销

`DELETE /app/auth/account`　**需登录**

```json
{ "reason": "no_longer_needed", "confirmDeleteCloudData": true }
```

**当前实现（待 PRD 确认「云端数据流程」后定稿）**：
- `app_user.del_flag = '1'`、`status = '1'`，`deleted_at = now()`；
- 若有 `apple_refresh_token`，调用 Apple revoke；
- 清除所有 `login_tokens:{user_key}` 缓存；
- `app_photo` 标记 `status = 'PENDING_DELETE'`（S3 物理删除策略与保留天数**待定**，不擅自删除）；
- `app_ai_session` / `app_ai_message` / `app_feedback` 保留匿名化审计数据（PRD 待定）。

---

## 5. 用户档案与隐私接口

| 方法 | 路径 | 鉴权 | 说明 |
|---|---|---|---|
| GET | `/app/user/profile` | 需登录 | 返回 `app_user` 基础信息 + `app_user_profile` 画像 + 绑定列表 |
| PUT | `/app/user/profile` | 需登录 | 更新 `nickName`、`avatarUrl`、`gender`、`birthYear`、`hairLength`、`hairType`、`faceShape`、`stylePreference`、`dressingHabit`（PRD F-002 的「初设定义」，用户可修改） |
| POST | `/app/user/privacy/consent` | 需登录 | Body：`{"privacyVersion":"v1.0","action":"AGREE"\|"WITHDRAW"}`；写 `app_consent_log`，撤回后禁止使用照片上传/AI 功能 |
| POST | `/app/user/feedback` | 需登录 | 问题反馈入口（PRD 沟通记录第 6 点）：`type`、`content`、`contact`、`appVersion`、`deviceModel` → `app_feedback` |

---

## 6. 登录态拦截矩阵（PRD 明确要求）

| 功能 / 入口 | PRD 来源 | 是否必须登录 | 未登录返回 |
|---|---|---|---|
| 照片上传入口（AI 造型） | F-001、沟通第 4 点 | ✅ 必须 | `401 请先登录` |
| 我的工具绑定（扫码/输入型号） | F-003、沟通第 4 点 | ✅ 必须 | `401 请先登录` |
| AI 问答（自由提问/快捷问题） | F-008/009、沟通第 4 点 | ✅ 必须 | `401 请先登录` |
| 用户评价 / 评论 | F-011/012、沟通第 2 点 | ✅ 建议绑定设备后开放（待定） | `403 请先绑定设备` |
| 热门造型 / 视频浏览、搜索 | F-007/013~017 | ❌ 无需登录（无游客模式指无需注册即可浏览公开内容，如需严格登录请确认） | — |
| 个人中心 / 隐私同意 / 注销 | 全局、F-020 | ✅ 必须 | `401 请先登录` |

> **需你确认的歧义点**：PRD 写「无游客模式，必须需要注册」，但同时又要求「上传照片、工具绑定、AI 问答做登录态拦截」，说明「浏览热门内容」可能允许未登录。明天开工前请确认热门页是否也需要强制登录。

---

## 7. 验签与安全检查清单（明天实现时逐条核对）

- [ ] Google ID Token：JWKS 缓存 + kid 轮换；`iss`、`aud`（按 iOS/Android/Web 分别配置）、`exp`、`email_verified`、`sub`
- [ ] Apple Identity Token：JWKS 缓存 + kid 轮换；`iss`、`aud`=Services ID、`exp`、`sub`、`nonce`
- [ ] Apple `authorizationCode` 换 `refresh_token`（ES256 用 `.p8`）；`refresh_token` 加密落库；注销调 revoke
- [ ] 邮箱验证码：60s 频控、300s 有效、5 次错误锁定 10 分钟、10 封/日/邮箱、明文不落库不写日志
- [ ] 密码：BCrypt、8~64 位字母+数字；连续 5 次错误锁定 10 分钟
- [ ] 防账号劫持：第三方 `sub` 未绑定但邮箱已存在时，**绝不自动合并**，要求已登录态显式绑定
- [ ] 邮箱统一小写；`app_user_oauth` 建 `(provider, provider_user_id)` 唯一索引
- [ ] 所有注册/绑定/注销接口支持 `X-Idempotency-Key` 幂等
- [ ] 登录审计 `app_auth_log` 记录成功/失败、IP、设备系统、失败原因

---

## 8. 后续业务模块接口占位（与表结构对齐）

| 功能 | 建议接口 | 对应表 | 阶段 |
|---|---|---|---|
| 照片上传 / 删除 | `POST /app/photos`、`DELETE /app/photos/{id}` | `app_photo` | 二期 |
| AI 造型分析 | `POST /app/ai/style/analyze` | `app_ai_session`、`app_ai_message` | 二期（接 ChatGPT） |
| AI 问答 | `POST /app/ai/qa/ask`（SSE 流式） | `app_ai_session`、`app_ai_message` | 二期 |
| 我的工具绑定 / 解绑 | `GET/POST/DELETE /app/tools` | `app_device`、`app_product_sku` | 二期 |
| 参数设置建议 / FAQ | `GET /app/tools/{sku}/params`、`GET /app/tools/{sku}/faq` | `app_product_sku`、`app_faq` | 二期 |
| 教程列表 / 详情 | `GET /app/tutorials` | `app_tutorial` | 二期 |
| 热门视频 / 搜索 / 分类 | `GET /app/videos`、`GET /app/videos/search` | `app_content_video` | 二期 |
| 真实评价 | `GET /app/reviews` | `app_review` | 二期 |
| 后台首页运营指标 | `GET /system/app/overview`（后台侧） | `app_user` 等聚合 | 二期 |

---

## 9. 错误码约定

沿用若依 `R<T>` 的 `code` 字段；建议 App 业务错误码使用 **1xxx** 段，避免与 HTTP 状态码混淆：

| code | msg（英文默认） | 场景 |
|---|---|---|
| 1001 | `Invalid or expired verification code` | 邮箱验证码错误/过期 |
| 1002 | `Verification code too frequent` | 60 秒内重发 |
| 1003 | `Email already registered` | 邮箱已注册 |
| 1004 | `Invalid credentials` | 邮箱或密码错误 |
| 1005 | `Account disabled or deleted` | 账号停用/注销 |
| 1006 | `Account temporarily locked` | 密码/验证码连续错误 |
| 1007 | `Invalid third-party identity token` | Google/Apple 验签失败 |
| 1008 | `Account conflict, please sign in and link manually` | 第三方邮箱已绑定其他账号 |
| 1009 | `Third-party account already linked` | 绑定冲突 |
| 1010 | `Privacy policy consent required` | 未同意隐私政策 |
| 1011 | `At least one login method must remain` | 解绑最后一种方式 |
| 1012 | `Email delivery failed` | SES 发送失败 |

HTTP 401 由网关 `AuthFilter` 原样返回，客户端据此跳转登录页。

---

## 10. 明天开工前置条件与顺序

**需你提供 / 确认（阻塞真机联调，不阻塞本地接口开发）**：
1. Google Cloud：iOS / Android / Web 三个 OAuth Client ID（+ Web Secret，仅 Web 端需要）
2. Apple Developer：Team ID、Services ID、Key ID、`AuthKey_XXXXXXXX.p8` 私钥；确认开发者账号主体（美国 / 中国香港）
3. AWS SES：发信域名验证与 `no-reply@tymobeauty.com` 身份
4. 确认「热门内容是否强制登录」「账号注销后云端数据保留策略」

**建议执行顺序**：
1. `sql/tymo_app_20261224.sql`（PostgreSQL 17 语法）已导入 `ry_cloud`，16 张 App 表就绪
2. 生成 `tymo-app` 模块骨架 + Nacos 路由/白名单与 `tymo-app-dev.yml`
3. 实现邮箱验证码 + 邮箱注册/登录 + `AppLoginUser` / `AppTokenService`（与网关联调 401/续期）
4. 实现 Google ID Token 验签登录
5. 实现 Apple Identity Token 验签登录 + refresh_token 存储
6. 实现绑定/解绑、账号注销、用户档案与隐私同意
7. 接口自测（Postman/curl）+ 后台首页运营指标联调
