package com.tymo.app.integration;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.util.Map;
import java.util.UUID;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.test.web.servlet.MvcResult;
import com.tymo.app.domain.AuthErrorCode;
import com.tymo.app.security.AuthContext;
import com.tymo.app.support.TestFixtures;
import tools.jackson.databind.JsonNode;

/**
 * T20 契约测试：断言全部对外 API 的请求/响应字段与统一响应包装 {@code {code,message,data,traceId}}，
 * 以及当前生效的错误码（AUTH-1002~1009、1014~1017）的 HTTP 状态与安全响应体
 * （不泄露密码、哈希、令牌）。走真实 MockMvc + 拦截器 + 全局异常处理器 + PostgreSQL/Redis。
 * <p>
 * 说明：邮箱密码登录与独立注册流程已下线，{@code AUTH-1001/1010/1011/1012/1013} 保留枚举定义
 * 但不再由接口触发，故不在本契约用例中逐一触发。
 *
 * @author tymo
 */
class ApiContractTest
{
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

    /**
     * API 契约：#4 login/email-code/code、#5 login/email-code、#12 consent、#6 oauth google native、
     * #7 oauth apple native、#9 token/refresh、#10 logout、#11 account/delete、#13 me、
     * #14 sessions、#15 DELETE sessions/{sid}。
     */
    @Test
    void allApiEndpointsHonorJsonContract() throws Exception
    {
        String email = "contract-main@example.com";

        // #4 POST /login/email-code/code（未注册邮箱允许发码）
        MvcResult r4code = fx.postJson("/api/v1/auth/login/email-code/code", Map.of("email", email));
        assertSuccessNull(r4code);

        // #5 POST /login/email-code：首次登录自动注册并返回令牌对
        MvcResult r5 = fx.postJson("/api/v1/auth/login/email-code", Map.of(
                "email", email,
                "code", fx.latestCode(email),
                "deviceOs", "IOS",
                "deviceModel", "iPhone16",
                "appVersion", "1.2.0"));
        JsonNode d5 = assertSuccessData(r5);
        assertTokenPayload(d5);
        assertUserPayload(d5.path("user"));
        assertEquals(email, d5.path("user").path("email").asString());
        assertEquals("EMAIL", d5.path("user").path("registerSource").asString());
        assertTrue(d5.path("user").path("needConsent").asBoolean());
        String access1 = d5.path("accessToken").asString();
        String refresh1 = d5.path("refreshToken").asString();
        String sid1 = fx.jwtTokenProvider.parse(access1).sid();

        // #12 POST /consent：先同意当前隐私政策，后续受保护接口放行
        MvcResult r12 = fx.postJson("/api/v1/auth/consent", Map.of(
                "policyVersion", TestFixtures.POLICY_VERSION, "action", "AGREE"), access1);
        JsonNode d12 = assertSuccessData(r12);
        assertEquals(TestFixtures.POLICY_VERSION, d12.path("privacyVersion").asString());
        assertFalse(d12.path("privacyAgreedAt").isNull());

        // 第二台设备：再次验证码登录同一账号
        JsonNode dSecond = fx.loginEmailCode(email, "ANDROID", "Pixel9");
        assertTokenPayload(dSecond);
        assertUserPayload(dSecond.path("user"));
        assertEquals(email, dSecond.path("user").path("email").asString());
        String access2 = dSecond.path("accessToken").asString();
        String sid2 = fx.jwtTokenProvider.parse(access2).sid();

        // #9 POST /token/refresh
        MvcResult r9 = fx.postJson("/api/v1/auth/token/refresh", Map.of("refreshToken", refresh1));
        JsonNode d9 = assertSuccessData(r9);
        assertFalse(d9.path("accessToken").asString().isBlank());
        assertFalse(d9.path("refreshToken").asString().isBlank());
        assertEquals(7200L, d9.path("expiresIn").asLong());
        assertFalse(d9.path("sid").asString().isBlank());
        String rotatedAccess1 = d9.path("accessToken").asString();

        // #13 GET /me
        MvcResult r13 = fx.get("/api/v1/auth/me", rotatedAccess1);
        JsonNode d13 = assertSuccessData(r13);
        assertUserPayload(d13);
        assertEquals(email, d13.path("email").asString());
        assertFalse(d13.path("needConsent").asBoolean());

        // #14 GET /sessions
        MvcResult r14 = fx.get("/api/v1/auth/sessions", rotatedAccess1);
        JsonNode d14 = assertSuccessData(r14);
        assertTrue(d14.isArray());
        assertEquals(2, d14.size());
        boolean hasCurrent = false;
        boolean hasSid2 = false;
        for (JsonNode session : d14)
        {
            assertSessionPayload(session);
            if (session.path("current").asBoolean())
            {
                hasCurrent = true;
                assertEquals(sid1, session.path("sid").asString());
            }
            if (sid2.equals(session.path("sid").asString()))
            {
                hasSid2 = true;
            }
        }
        assertTrue(hasCurrent, "列表应包含当前设备标记");
        assertTrue(hasSid2, "列表应包含第二台设备");

        // #15 DELETE /sessions/{sid}：踢出第二台设备
        MvcResult r15 = fx.delete("/api/v1/auth/sessions/" + sid2, rotatedAccess1);
        assertSuccessNull(r15);
        assertEquals(401, fx.status(fx.get("/api/v1/auth/me", access2)));

        // #10 POST /logout：仅清当前设备
        MvcResult r10 = fx.postJson("/api/v1/auth/logout", "{}", rotatedAccess1);
        assertSuccessNull(r10);
        assertEquals(401, fx.status(fx.get("/api/v1/auth/me", rotatedAccess1)));

        // #11 POST /account/delete：重新走一次邮箱验证码登录后凭新会话注销（无密码账号）
        JsonNode relogin = fx.loginEmailCode(email, "IOS", "iPhone16");
        MvcResult r11 = fx.postJson("/api/v1/auth/account/delete",
                Map.of(), relogin.path("accessToken").asString());
        assertSuccessNull(r11);

        // #6 POST /oauth/google/native：App Google SDK idToken 登录
        String oauthEmail = "contract-oauth@example.com";
        String googleNonce = "contract-google-nonce";
        MvcResult r6 = fx.googleNativeLogin(
                fx.googleIdToken("contract-google-sub", oauthEmail, googleNonce, true),
                googleNonce, "IOS", "iPhone16");
        JsonNode d6 = assertSuccessData(r6);
        assertTokenPayload(d6);
        assertUserPayload(d6.path("user"));
        assertEquals(oauthEmail, d6.path("user").path("email").asString());
        assertEquals("GOOGLE", d6.path("user").path("registerSource").asString());

        // #7 POST /oauth/apple/native：App Apple SDK identityToken + authorizationCode 登录
        String appleEmail = "contract-apple@example.com";
        fx.appleHttp.respondExchange(null, "rt-contract-apple");
        MvcResult r7 = fx.appleNativeLogin(
                fx.appleNativeIdToken("contract-apple-sub", appleEmail, null, true, false),
                "contract-apple-code", "Contract Apple", null, "IOS", "iPhone16");
        JsonNode d7 = assertSuccessData(r7);
        assertTokenPayload(d7);
        assertUserPayload(d7.path("user"));
        assertEquals(appleEmail, d7.path("user").path("email").asString());
        assertEquals("APPLE", d7.path("user").path("registerSource").asString());
    }

    /** 当前生效的错误码逐一触发并断言 HTTP 状态、统一错误包装与无敏感信息泄露。 */
    @Test
    void activeErrorCodesMapToDeclaredHttpStatusAndSafeEnvelope() throws Exception
    {
        // 枚举保留历史 17 个错误码以兼容错误码表，但其中 5 个随注册/密码登录下线不再触发
        assertEquals(17, AuthErrorCode.values().length);

        // AUTH-1002 账号已停用或已注销 → 403
        String e1002 = "contract-err-1002@example.com";
        fx.insertEmailUser(e1002);
        fx.executeUpdate("UPDATE app_user SET status='1' WHERE email=?", e1002);
        assertError(fx.postJson("/api/v1/auth/login/email-code/code", Map.of("email", e1002)),
                AuthErrorCode.AUTH_1002);
        assertError(fx.postJson("/api/v1/auth/login/email-code", Map.of(
                "email", e1002, "code", "123456", "deviceOs", "IOS", "deviceModel", "iPhone16")),
                AuthErrorCode.AUTH_1002);

        // AUTH-1003 需先同意最新隐私政策 → 403（needConsent=true 时访问 /me）
        String e1003 = "contract-err-1003@example.com";
        fx.insertUser(e1003, null, "EMAIL", "2025.01.1");
        JsonNode login1003 = fx.loginEmailCode(e1003, "IOS", "iPhone16");
        assertError(fx.get("/api/v1/auth/me", login1003.path("accessToken").asString()),
                AuthErrorCode.AUTH_1003);

        // AUTH-1004 验证码错误或已过期 → 400
        String e1004 = "contract-err-1004@example.com";
        assertEquals(200, fx.status(fx.postJson("/api/v1/auth/login/email-code/code",
                Map.of("email", e1004))));
        String realCode = fx.latestCode(e1004);
        assertError(fx.postJson("/api/v1/auth/login/email-code", Map.of(
                "email", e1004, "code", wrongCode(realCode), "deviceOs", "IOS",
                "deviceModel", "iPhone16")), AuthErrorCode.AUTH_1004);

        // AUTH-1005 验证码发送过频 → 429
        String e1005 = "contract-err-1005@example.com";
        assertEquals(200, fx.status(fx.postJson("/api/v1/auth/login/email-code/code",
                Map.of("email", e1005))));
        assertError(fx.postJson("/api/v1/auth/login/email-code/code", Map.of("email", e1005)),
                AuthErrorCode.AUTH_1005);

        // AUTH-1006 Refresh Token 失效或会话不存在 → 401
        assertError(fx.postJson("/api/v1/auth/token/refresh",
                Map.of("refreshToken", "rt_v1." + UUID.randomUUID() + ".missing")),
                AuthErrorCode.AUTH_1006);

        // AUTH-1007 检测到令牌重放 → 401
        String e1007 = "contract-err-1007@example.com";
        fx.insertEmailUser(e1007);
        JsonNode login1007 = fx.loginEmailCode(e1007, "IOS", "iPhone16");
        String oldRefresh = login1007.path("refreshToken").asString();
        assertEquals(200, fx.status(fx.postJson("/api/v1/auth/token/refresh",
                Map.of("refreshToken", oldRefresh))));
        assertError(fx.postJson("/api/v1/auth/token/refresh",
                Map.of("refreshToken", oldRefresh)), AuthErrorCode.AUTH_1007);

        // AUTH-1008 第三方账号与已有绑定冲突 → 409
        String e1008 = "contract-err-1008@example.com";
        long uid1008 = fx.insertEmailUser(e1008);
        fx.executeUpdate("INSERT INTO app_user_oauth (user_id, provider, provider_user_id, "
                        + "provider_email, bind_time, create_by, update_by) "
                        + "VALUES (?, 'GOOGLE', ?, ?, CURRENT_TIMESTAMP, 'APP', 'APP')",
                uid1008, "prebound-sub-1008", e1008);
        assertError(fx.googleNativeLogin(
                fx.googleIdToken("conflict-sub-1008", e1008, null, true), null, "IOS", "iPhone16"),
                AuthErrorCode.AUTH_1008);

        // AUTH-1009 Apple 授权码已失效/撤销 → 401
        fx.appleHttp.respondError(400, "{\"error\":\"invalid_grant\"}");
        assertError(fx.appleNativeLogin(
                fx.appleNativeIdToken("contract-apple-1009", "contract-err-1009@example.com", null, true, false),
                "c1009", "Apple 1009", null, "IOS", "iPhone16"), AuthErrorCode.AUTH_1009);

        // AUTH-1014 原生 OAuth idToken/identityToken 非法 → 400
        assertError(fx.googleNativeLogin("invalid-google-id-token", null, "IOS", "iPhone16"),
                AuthErrorCode.AUTH_1014);
        assertError(fx.appleNativeLogin("invalid-apple-identity-token", "any-code", "Bad", null,
                "IOS", "iPhone16"), AuthErrorCode.AUTH_1014);

        // AUTH-1015 邮箱被退信/投诉拉黑 → 400
        String e1015 = "contract-err-1015@example.com";
        fx.emailBlacklist.block(e1015, "BOUNCE");
        assertError(fx.postJson("/api/v1/auth/login/email-code/code", Map.of("email", e1015)),
                AuthErrorCode.AUTH_1015);

        // AUTH-1016 访问令牌无效或已过期 → 401
        assertError(fx.get("/api/v1/auth/me", null), AuthErrorCode.AUTH_1016);

        // AUTH-1017 邮件服务暂时不可用 → 503
        fx.sesFail = true;
        assertError(fx.postJson("/api/v1/auth/login/email-code/code",
                Map.of("email", "contract-err-1017@example.com")), AuthErrorCode.AUTH_1017);
        fx.sesFail = false;
    }

    // ------------------------------------------------------------------ assertions

    private void assertSuccessNull(MvcResult result) throws Exception
    {
        JsonNode body = assertEnvelope(result, 200, "0");
        assertEquals("OK", body.path("message").asString());
        assertTrue(body.path("data").isNull());
    }

    private JsonNode assertSuccessData(MvcResult result) throws Exception
    {
        JsonNode body = assertEnvelope(result, 200, "0");
        assertEquals("OK", body.path("message").asString());
        assertFalse(body.path("data").isNull());
        return body.path("data");
    }

    private JsonNode assertError(MvcResult result, AuthErrorCode errorCode) throws Exception
    {
        JsonNode body = assertEnvelope(result, errorCode.getHttpStatus().value(), errorCode.getCode());
        assertEquals(errorCode.getMessage(), body.path("message").asString());
        assertTrue(body.path("data").isNull());
        String raw = result.getResponse().getContentAsString(StandardCharsets.UTF_8);
        assertFalse(raw.contains("$2a$"), "响应不得包含密码哈希: " + raw);
        assertFalse(raw.contains("rt_v1."), "响应不得包含 Refresh Token: " + raw);
        assertFalse(raw.contains("eyJ"), "响应不得包含 JWT: " + raw);
        return body;
    }

    private JsonNode assertEnvelope(MvcResult result, int expectedStatus, String expectedCode) throws Exception
    {
        assertEquals(expectedStatus, fx.status(result));
        JsonNode body = fx.body(result);
        assertTrue(body.has("code"), "响应缺少 code: " + body);
        assertTrue(body.has("message"), "响应缺少 message: " + body);
        assertTrue(body.has("data"), "响应缺少 data: " + body);
        assertTrue(body.has("traceId"), "响应缺少 traceId: " + body);
        assertEquals(expectedCode, body.path("code").asString());
        assertFalse(body.path("message").asString().isBlank());
        assertFalse(body.path("traceId").asString().isBlank());
        return body;
    }

    private void assertTokenPayload(JsonNode data)
    {
        assertTrue(data.has("accessToken"));
        assertTrue(data.has("refreshToken"));
        assertTrue(data.has("expiresIn"));
        assertTrue(data.has("tokenType"));
        assertTrue(data.has("user"));
        assertFalse(data.path("accessToken").asString().isBlank());
        assertFalse(data.path("refreshToken").asString().isBlank());
        assertEquals(7200L, data.path("expiresIn").asLong());
        assertEquals("Bearer", data.path("tokenType").asString());
        assertFalse(data.toString().contains("password"));
        assertFalse(data.toString().contains("$2a$"));
    }

    private void assertUserPayload(JsonNode user)
    {
        assertTrue(user.isObject());
        assertTrue(user.path("userId").isNumber());
        assertTrue(user.path("userId").asLong() > 0);
        assertTrue(user.has("userNo"));
        assertTrue(user.has("email"));
        assertTrue(user.has("nickName"));
        assertTrue(user.has("avatarUrl"));
        assertTrue(user.has("locale"));
        assertTrue(user.has("registerSource"));
        assertTrue(user.has("privacyVersion"));
        assertTrue(user.has("status"));
        assertTrue(user.has("needConsent"));
        assertTrue(user.path("needConsent").isBoolean());
        assertFalse(user.has("password"));
    }

    private void assertSessionPayload(JsonNode session)
    {
        assertTrue(session.isObject());
        assertFalse(session.path("sid").asString().isBlank());
        assertTrue(session.has("deviceOs"));
        assertTrue(session.has("deviceModel"));
        assertTrue(session.has("appVersion"));
        assertTrue(session.has("ipaddr"));
        assertTrue(session.has("lastActiveAt"));
        assertFalse(session.path("lastActiveAt").isNull());
        assertTrue(session.has("current"));
        assertTrue(session.path("current").isBoolean());
    }

    private static String wrongCode(String code)
    {
        char first = code.charAt(0);
        char replacement = first == '9' ? '0' : (char) (first + 1);
        return replacement + code.substring(1);
    }
}
