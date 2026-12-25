package com.tymo.app.integration;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Instant;
import java.util.Map;
import java.util.UUID;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.test.web.servlet.MvcResult;
import com.tymo.app.security.AuthContext;
import com.tymo.app.support.TestFixtures;
import tools.jackson.databind.JsonNode;

/**
 * T20 全链路集成测试（App 原生 SDK OAuth 主链路）：Google idToken 登录、Apple identityToken +
 * authorizationCode 登录、身份归并、中继邮箱隔离、refresh_token 加密落库、Apple 注销 revoke（SC-6、SC-8）。
 * <p>
 * 外部 Apple token/revoke 端点使用可编程替身，id_token 用运行时生成的 RSA 密钥签发；
 * PostgreSQL 单连接事务回滚、Redis 随机前缀，测后无残留。
 *
 * @author tymo
 */
class OAuthIntegrationTest
{
    private static final String GOOGLE_SUB = "google-sub-t20-1";
    private static final String APPLE_SUB = "apple-sub-t20-1";

    private TestFixtures fx;

    @BeforeEach
    void setUp() throws Exception
    {
        fx = TestFixtures.start();
    }

    @AfterEach
    void tearDown() throws Exception
    {
        AuthContext.clear();
        if (fx != null)
        {
            fx.close();
        }
    }

    @Test
    void sc06GoogleNativeIdTokenLoginCreatesConsentPendingUser() throws Exception
    {
        String email = "sc06-google@example.com";
        String sub = GOOGLE_SUB + "-" + UUID.randomUUID();
        String rawNonce = "google-raw-nonce-" + UUID.randomUUID();

        MvcResult login = fx.googleNativeLogin(fx.googleIdToken(sub, email, rawNonce, true), rawNonce,
                "IOS", "iPhone16");
        assertEquals(200, fx.status(login));
        JsonNode data = fx.okData(login);
        String accessToken = data.path("accessToken").asString();
        String refreshToken = data.path("refreshToken").asString();
        assertFalse(accessToken.isBlank());
        assertFalse(refreshToken.isBlank());
        assertEquals(7200L, data.path("expiresIn").asLong());
        assertEquals("Bearer", data.path("tokenType").asString());

        JsonNode user = data.path("user");
        long userId = user.path("userId").asLong();
        assertEquals(email, user.path("email").asString());
        assertEquals("GOOGLE", user.path("registerSource").asString());
        assertEquals("TYMO Google User", user.path("nickName").asString());
        // OAuth 新建账号尚未同意隐私政策 → needConsent=true，受保护接口被门禁拦截直至 /consent
        assertTrue(user.path("needConsent").asBoolean());
        assertEquals(403, fx.status(fx.get("/api/v1/auth/me", accessToken)));

        MvcResult consent = fx.postJson("/api/v1/auth/consent",
                Map.of("policyVersion", TestFixtures.POLICY_VERSION, "action", "AGREE"), accessToken);
        assertEquals(200, fx.status(consent));
        MvcResult me = fx.get("/api/v1/auth/me", accessToken);
        assertEquals(200, fx.status(me));
        assertEquals(email, fx.okData(me).path("email").asString());

        // 落库：OAuth-only 无密码、register_source=GOOGLE、oauth 绑定与审计
        assertEquals(1, fx.count("SELECT count(*) FROM app_user WHERE user_id=? AND email=? "
                + "AND password IS NULL AND register_source='GOOGLE' AND status='0' AND del_flag='0'",
                userId, email));
        assertEquals(1, fx.count("SELECT count(*) FROM app_user_oauth WHERE user_id=? AND provider='GOOGLE' "
                + "AND provider_user_id=? AND provider_email=?", userId, sub, email));
        assertTrue(fx.count("SELECT count(*) FROM app_auth_log WHERE login_type='GOOGLE' AND status='0' "
                + "AND user_id=? AND identifier=?", userId, email) >= 1);
    }

    @Test
    void sc06GoogleNativeAutoBindsExistingEmailAndRejectsConflictUnverifiedAndBadToken() throws Exception
    {
        String email = "sc06-bind@example.com";
        long existingUid = fx.insertEmailUser(email);

        // 有效邮箱命中已有账号 → 自动绑定并沿用原 user_id；无 nonce 的 id_token 也允许
        String subA = GOOGLE_SUB + "-a";
        MvcResult boundResult = fx.googleNativeLogin(fx.googleIdToken(subA, email, null, true), null,
                "IOS", "iPhone16");
        assertEquals(200, fx.status(boundResult));
        JsonNode bound = fx.okData(boundResult);
        assertEquals(existingUid, bound.path("user").path("userId").asLong());
        assertEquals("EMAIL", bound.path("user").path("registerSource").asString());
        assertFalse(bound.path("user").path("needConsent").asBoolean());
        assertEquals(1, fx.count("SELECT count(*) FROM app_user WHERE email=? AND del_flag='0'", email));
        assertEquals(1, fx.count("SELECT count(*) FROM app_user_oauth WHERE user_id=? AND provider='GOOGLE' "
                + "AND provider_user_id=?", existingUid, subA));

        // 同邮箱已绑定其他 Google sub → 409 AUTH-1008，不新增绑定
        MvcResult conflict = fx.googleNativeLogin(fx.googleIdToken(GOOGLE_SUB + "-b", email, null, true),
                null, "IOS", "iPhone16");
        assertEquals(409, fx.status(conflict));
        assertEquals("AUTH-1008", fx.body(conflict).path("code").asString());
        assertEquals(1, fx.count("SELECT count(*) FROM app_user_oauth WHERE user_id=?", existingUid));

        // 未认证邮箱不得用于归并/新建（Google email_verified=false → 400 AUTH-1014）
        String unverified = "sc06-unverified@example.com";
        MvcResult unverifiedResult = fx.googleNativeLogin(
                fx.googleIdToken(GOOGLE_SUB + "-c", unverified, null, false), null, "IOS", "iPhone16");
        assertEquals(400, fx.status(unverifiedResult));
        assertEquals("AUTH-1014", fx.body(unverifiedResult).path("code").asString());
        assertEquals(0, fx.count("SELECT count(*) FROM app_user WHERE email=?", unverified));

        // iOS 客户端 ID 作为 aud 在 allowed-audiences 白名单内 → 允许
        String iosEmail = "sc06-ios-aud@example.com";
        MvcResult iosAud = fx.googleNativeLogin(
                fx.googleIdToken(GOOGLE_SUB + "-ios", iosEmail, null, true, TestFixtures.GOOGLE_IOS_CLIENT_ID),
                null, "IOS", "iPhone16");
        assertEquals(200, fx.status(iosAud));

        // 未在白名单的 aud → 400 AUTH-1014
        MvcResult badAud = fx.googleNativeLogin(
                fx.googleIdToken(GOOGLE_SUB + "-evil", "sc06-bad-aud@example.com", null, true,
                        "evil-client.apps.googleusercontent.com"), null, "IOS", "iPhone16");
        assertEquals(400, fx.status(badAud));
        assertEquals("AUTH-1014", fx.body(badAud).path("code").asString());

        // token 携带 nonce 但请求未回传 nonce → 400 AUTH-1014
        MvcResult missingNonce = fx.googleNativeLogin(
                fx.googleIdToken(GOOGLE_SUB + "-nonce", "sc06-nonce@example.com", "nonce-in-token", true),
                null, "IOS", "iPhone16");
        assertEquals(400, fx.status(missingNonce));
        assertEquals("AUTH-1014", fx.body(missingNonce).path("code").asString());

        // 非法 JWT 格式 → 400 AUTH-1014
        MvcResult malformed = fx.googleNativeLogin("not-a-jwt", null, "IOS", "iPhone16");
        assertEquals(400, fx.status(malformed));
        assertEquals("AUTH-1014", fx.body(malformed).path("code").asString());

        // 停用账号 → 403 AUTH-1002
        String disabledEmail = "sc06-disabled@example.com";
        long disabledUid = fx.insertEmailUser(disabledEmail);
        fx.executeUpdate("UPDATE app_user SET status='1' WHERE user_id=?", disabledUid);
        MvcResult disabled = fx.googleNativeLogin(
                fx.googleIdToken(GOOGLE_SUB + "-disabled", disabledEmail, null, true), null,
                "IOS", "iPhone16");
        assertEquals(403, fx.status(disabled));
        assertEquals("AUTH-1002", fx.body(disabled).path("code").asString());
    }

    @Test
    void sc06AppleNativeLoginPersistsEncryptedRefreshToken() throws Exception
    {
        String email = "sc06-apple@example.com";
        String sub = APPLE_SUB + "-" + UUID.randomUUID();
        String rawNonce = "apple-raw-nonce-" + UUID.randomUUID();
        String refreshPlain = "rt-apple-plain-" + UUID.randomUUID().toString().substring(0, 8);

        // Apple token 端点响应中不带 id_token 也可完成（仅需 refresh_token）
        fx.appleHttp.respondExchange(null, refreshPlain);
        MvcResult login = fx.appleNativeLogin(
                fx.appleNativeIdToken(sub, email, rawNonce, true, false),
                "apple-code-1", "Apple User", rawNonce, "IOS", "iPhone16");
        assertEquals(200, fx.status(login));
        JsonNode data = fx.okData(login);
        long userId = data.path("user").path("userId").asLong();
        assertEquals(email, data.path("user").path("email").asString());
        assertEquals("APPLE", data.path("user").path("registerSource").asString());
        assertEquals("Apple User", data.path("user").path("nickName").asString());
        assertFalse(data.path("accessToken").asString().isBlank());

        // Apple token 表单：无 redirect_uri、无 PKCE、client_id 为 Bundle ID、client_secret 为 ES256 JWT
        assertEquals(TestFixtures.APPLE_TOKEN_ENDPOINT, fx.appleHttp.lastUrl);
        Map<String, String> form = fx.appleHttp.lastForm;
        assertEquals("authorization_code", form.get("grant_type"));
        assertEquals("apple-code-1", form.get("code"));
        assertEquals(TestFixtures.APPLE_CLIENT_ID, form.get("client_id"));
        assertFalse(form.containsKey("redirect_uri"));
        assertFalse(form.containsKey("code_verifier"));
        assertNotNull(form.get("client_secret"));
        assertEquals(3, form.get("client_secret").split("\\.").length);

        // refresh_token 以 AES-GCM 密文落库，可解密回明文；日志/库中不出现明文
        String stored = fx.queryString("SELECT CAST(apple_refresh_token AS varchar) FROM app_user_oauth "
                + "WHERE user_id=? AND provider='APPLE' AND provider_user_id=?", userId, sub);
        assertNotNull(stored);
        assertNotEquals(refreshPlain, stored);
        assertFalse(stored.contains(refreshPlain));
        assertEquals(refreshPlain, fx.cryptoService.decrypt(stored));
        assertEquals(email, fx.queryString("SELECT provider_email FROM app_user_oauth WHERE user_id=? "
                + "AND provider='APPLE'", userId));
        assertTrue(fx.count("SELECT count(*) FROM app_auth_log WHERE login_type='APPLE' AND status='0' "
                + "AND user_id=?", userId) >= 1);

        // 授权码已被使用/撤销 → 401 AUTH-1009
        fx.appleHttp.respondError(400, "{\"error\":\"invalid_grant\"}");
        MvcResult revoked = fx.appleNativeLogin(
                fx.appleNativeIdToken(APPLE_SUB + "-revoked", "sc06-apple-revoked@example.com",
                        null, true, false), "used-code", "Apple Revoked", null, "IOS", "iPhone16");
        assertEquals(401, fx.status(revoked));
        assertEquals("AUTH-1009", fx.body(revoked).path("code").asString());

        // token 端点响应 id_token 的 sub 与 identityToken 不一致 → 400 AUTH-1014
        fx.appleHttp.respondExchange(fx.appleIdToken("other-sub", email, null, true, false), "rt-mismatch");
        MvcResult mismatch = fx.appleNativeLogin(
                fx.appleNativeIdToken(APPLE_SUB + "-mismatch", "sc06-mismatch@example.com",
                        null, true, false), "code-mismatch", "Mismatch", null, "IOS", "iPhone16");
        assertEquals(400, fx.status(mismatch));
        assertEquals("AUTH-1014", fx.body(mismatch).path("code").asString());

        // nonce 约定校验：请求传原始 nonce，token 中必须是 SHA-256(rawNonce)；错误 nonce → 400
        String rawNonce2 = "apple-raw-nonce-2";
        MvcResult wrongNonce = fx.appleNativeLogin(
                fx.appleNativeIdToken(APPLE_SUB + "-nonce", "sc06-nonce@example.com",
                        "another-raw-nonce", true, false),
                "code-nonce", "Nonce", rawNonce2, "IOS", "iPhone16");
        assertEquals(400, fx.status(wrongNonce));
        assertEquals("AUTH-1014", fx.body(wrongNonce).path("code").asString());

        // 缺少 authorizationCode → 400 参数校验
        MvcResult missingCode = fx.postJson("/api/v1/auth/oauth/apple/native",
                Map.of("identityToken", "x", "authorizationCode", ""));
        assertEquals(400, fx.status(missingCode));
    }

    @Test
    void sc06AppleNativeRelayEmailNeverBindsOrCreatesEmailAccount() throws Exception
    {
        String relayEmail = "relay-" + UUID.randomUUID().toString().substring(0, 8)
                + "@privaterelay.appleid.com";
        long existingUid = fx.insertEmailUser(relayEmail);
        String sub = APPLE_SUB + "-relay-" + UUID.randomUUID();
        fx.appleHttp.respondExchange(null, "rt-apple-relay-1");

        MvcResult login = fx.appleNativeLogin(
                fx.appleNativeIdToken(sub, relayEmail, null, true, true),
                "apple-relay-code", "Relay User", null, "IOS", "iPhone16");
        assertEquals(200, fx.status(login));
        JsonNode data = fx.okData(login);
        long newUid = data.path("user").path("userId").asLong();
        assertNotEquals(existingUid, newUid);
        assertTrue(data.path("user").path("email").isNull());
        assertEquals(1, fx.count("SELECT count(*) FROM app_user WHERE user_id=? AND email IS NULL", newUid));
        assertEquals(1, fx.count("SELECT count(*) FROM app_user WHERE user_id=? AND email=?",
                existingUid, relayEmail));
        assertEquals(relayEmail, fx.queryString("SELECT provider_email FROM app_user_oauth WHERE user_id=? "
                + "AND provider='APPLE' AND provider_user_id=?", newUid, sub));
    }

    @Test
    void sc08AppleDeleteRequiresFreshOAuthCallsRevokeAndUnbinds() throws Exception
    {
        String email = "sc08-apple@example.com";
        String sub = APPLE_SUB + "-del-" + UUID.randomUUID();
        String firstRefresh = "rt-apple-first-001";

        JsonNode firstLogin = appleLogin(email, sub, false, firstRefresh);
        String firstToken = firstLogin.path("accessToken").asString();
        String firstSid = fx.jwtTokenProvider.parse(firstToken).sid();

        // 会话创建时间超过 5 分钟：注销必须要求重新 OAuth 授权（AUTH-1016），且不触发 revoke
        fx.redis.opsForHash().put(fx.keys.session(firstSid), "createdAt",
                Instant.now().minusSeconds(6 * 60).toString());
        int callsBeforeStale = fx.appleHttp.calls;
        MvcResult stale = fx.postJson("/api/v1/auth/account/delete", "{}", firstToken);
        assertEquals(401, fx.status(stale));
        assertEquals("AUTH-1016", fx.body(stale).path("code").asString());
        assertEquals(callsBeforeStale, fx.appleHttp.calls);
        assertEquals("0", fx.queryString("SELECT del_flag FROM app_user WHERE user_id=?",
                firstLogin.path("user").path("userId").asLong()));

        // 近 5 分钟内新的 OAuth 登录会话 → 注销成功；先调用 Apple revoke 吊销最新 refresh_token
        String secondRefresh = "rt-apple-second-002";
        JsonNode freshLogin = appleLogin(email, sub, false, secondRefresh);
        String freshToken = freshLogin.path("accessToken").asString();
        String freshRefreshToken = freshLogin.path("refreshToken").asString();
        long userId = freshLogin.path("user").path("userId").asLong();
        fx.appleHttp.respondError(200, "{}");

        MvcResult deleted = fx.postJson("/api/v1/auth/account/delete", "{}", freshToken);
        assertEquals(200, fx.status(deleted));
        assertEquals(TestFixtures.APPLE_REVOKE_ENDPOINT, fx.appleHttp.lastUrl);
        Map<String, String> revokeForm = fx.appleHttp.lastForm;
        assertEquals(secondRefresh, revokeForm.get("token"));
        assertEquals("refresh_token", revokeForm.get("token_type_hint"));
        assertEquals(TestFixtures.APPLE_CLIENT_ID, revokeForm.get("client_id"));
        assertNotNull(revokeForm.get("client_secret"));

        // 软删 + 解绑 OAuth + 全端失效 + 审计
        assertEquals("2", fx.queryString("SELECT del_flag FROM app_user WHERE user_id=?", userId));
        assertEquals(0, fx.count("SELECT count(*) FROM app_user_oauth WHERE user_id=?", userId));
        assertEquals(1, fx.count("SELECT count(*) FROM app_auth_log WHERE login_type='DELETE' AND status='0' "
                + "AND user_id=?", userId));
        assertEquals(1, fx.count("SELECT count(*) FROM app_consent_log WHERE user_id=? AND action='WITHDRAW'",
                userId));
        assertEquals(401, fx.status(fx.get("/api/v1/auth/me", firstToken)));
        assertEquals(401, fx.status(fx.get("/api/v1/auth/me", freshToken)));
        MvcResult refreshAfterDelete = fx.postJson("/api/v1/auth/token/refresh",
                Map.of("refreshToken", freshRefreshToken));
        assertEquals(401, fx.status(refreshAfterDelete));
    }

    // ------------------------------------------------------------------ helpers

    private JsonNode appleLogin(String email, String sub, boolean privateRelay, String refreshToken)
            throws Exception
    {
        fx.appleHttp.respondExchange(null, refreshToken);
        MvcResult login = fx.appleNativeLogin(
                fx.appleNativeIdToken(sub, email, null, true, privateRelay),
                "code-" + sub, "Apple User", null, "IOS", "iPhone16");
        assertEquals(200, fx.status(login));
        return fx.okData(login);
    }
}
