package com.tymo.app.integration;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Instant;
import java.util.Date;
import java.util.Map;
import java.util.UUID;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.test.web.servlet.MvcResult;
import com.tymo.app.security.AuthContext;
import com.tymo.app.support.TestFixtures;
import com.tymo.common.core.utils.JwtUtils;
import tools.jackson.databind.JsonNode;

/**
 * T20 全链路集成测试（邮箱验证码登录即注册主链路）：真实 PostgreSQL + Redis、MockMvc 走完整 MVC 链路
 * （AuthInterceptor + 全局异常处理器 + JSON 序列化），SES 使用替身。
 *
 * @author tymo
 */
class AuthIntegrationTest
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

    @Test
    void sc01EmailCodeLoginAutoRegistersAndConsentGateOpensAfterAgree() throws Exception
    {
        String email = "sc01-autoreg@example.com";

        MvcResult sent = fx.postJson("/api/v1/auth/login/email-code/code", Map.of("email", email));
        assertEquals(200, fx.status(sent));
        JsonNode sentJson = fx.body(sent);
        assertEquals("0", sentJson.path("code").asString());
        assertTrue(sentJson.path("data").isNull());
        assertFalse(sentJson.path("traceId").asString().isBlank());
        assertTrue(fx.mails.containsKey(email));
        assertEquals(1, fx.count("SELECT count(*) FROM app_email_send_log WHERE email=? AND scene='LOGIN_BY_CODE' "
                + "AND status='0' AND request_id IS NOT NULL AND ipaddr=?", email, TestFixtures.CLIENT_IP));

        MvcResult loggedIn = fx.postJson("/api/v1/auth/login/email-code", Map.of(
                "email", email,
                "code", fx.latestCode(email),
                "deviceOs", "IOS",
                "deviceModel", "iPhone16",
                "appVersion", "1.2.0"));
        assertEquals(200, fx.status(loggedIn));
        JsonNode data = fx.okData(loggedIn);
        String accessToken = data.path("accessToken").asString();
        String refreshToken = data.path("refreshToken").asString();
        assertFalse(accessToken.isBlank());
        assertFalse(refreshToken.isBlank());
        assertEquals(7200L, data.path("expiresIn").asLong());
        assertEquals("Bearer", data.path("tokenType").asString());
        JsonNode user = data.path("user");
        long userId = user.path("userId").asLong();
        assertTrue(userId > 0);
        assertEquals(email, user.path("email").asString());
        assertEquals("EMAIL", user.path("registerSource").asString());
        assertTrue(user.path("privacyVersion").isNull());
        assertTrue(user.path("needConsent").asBoolean(), "自动注册的新账号首次登录需同意隐私政策");

        // 落库：登录即注册创建无密码账号，privacy_version 为空，审计含 REGISTER 与 EMAIL 两条
        assertEquals(1, fx.count("SELECT count(*) FROM app_user WHERE user_id=? AND email=? "
                + "AND password IS NULL AND password_set_at IS NULL AND register_source='EMAIL' "
                + "AND status='0' AND del_flag='0' AND privacy_version IS NULL "
                + "AND privacy_agreed_at IS NULL AND last_login_ip=? AND last_login_time IS NOT NULL",
                userId, email, TestFixtures.CLIENT_IP));
        assertEquals(1, fx.count("SELECT count(*) FROM app_auth_log WHERE login_type='REGISTER' "
                + "AND status='0' AND user_id=? AND identifier=? AND ipaddr=?",
                userId, email, TestFixtures.CLIENT_IP));
        assertEquals(1, fx.count("SELECT count(*) FROM app_auth_log WHERE login_type='EMAIL' "
                + "AND status='0' AND user_id=? AND identifier=? AND ipaddr=?",
                userId, email, TestFixtures.CLIENT_IP));

        // 会话 Redis 键已建立；未同意隐私政策前受保护接口被门禁拦截
        String sid = fx.jwtTokenProvider.parse(accessToken).sid();
        assertTrue(TestFixtures.isUuid(sid));
        assertTrue(Boolean.TRUE.equals(fx.redis.hasKey(fx.keys.session(sid))));
        assertTrue(Boolean.TRUE.equals(fx.redis.opsForSet().isMember(fx.keys.userSids(userId), sid)));
        MvcResult blocked = fx.get("/api/v1/auth/me", accessToken);
        assertEquals(403, fx.status(blocked));
        assertEquals("AUTH-1003", fx.body(blocked).path("code").asString());

        // 同意当前隐私政策后门禁放行
        MvcResult agreed = fx.postJson("/api/v1/auth/consent",
                Map.of("policyVersion", TestFixtures.POLICY_VERSION, "action", "AGREE"), accessToken);
        assertEquals(200, fx.status(agreed));
        assertEquals(1, fx.count("SELECT count(*) FROM app_consent_log WHERE user_id=? "
                + "AND policy_version=? AND action='AGREE'", userId, TestFixtures.POLICY_VERSION));
        MvcResult me = fx.get("/api/v1/auth/me", accessToken);
        assertEquals(200, fx.status(me));
        JsonNode meData = fx.okData(me);
        assertEquals(email, meData.path("email").asString());
        assertEquals(user.path("userNo").asString(), meData.path("userNo").asString());
        assertFalse(meData.path("needConsent").asBoolean());
        assertEquals(TestFixtures.POLICY_VERSION, meData.path("privacyVersion").asString());
    }

    @Test
    void sc02ExistingUserLoginCodeCreatesIndependentSessionsAndRejectsInactive() throws Exception
    {
        String email = "sc02-existing@example.com";
        long userId = fx.insertEmailUser(email);

        JsonNode deviceA = fx.loginEmailCode(email, "IOS", "iPhone16");
        JsonNode deviceB = fx.loginEmailCode(email, "ANDROID", "Pixel9");
        assertEquals(userId, deviceA.path("user").path("userId").asLong());
        assertEquals(email, deviceB.path("user").path("email").asString());
        assertFalse(deviceA.path("user").path("needConsent").asBoolean());
        assertNotEquals(deviceA.path("accessToken").asString(), deviceB.path("accessToken").asString());
        String sidA = fx.jwtTokenProvider.parse(deviceA.path("accessToken").asString()).sid();
        String sidB = fx.jwtTokenProvider.parse(deviceB.path("accessToken").asString()).sid();
        assertNotEquals(sidA, sidB, "多设备登录必须生成独立 sid");
        assertEquals(1, fx.count("SELECT count(*) FROM app_user WHERE email=?", email));
        assertEquals(TestFixtures.CLIENT_IP,
                fx.queryString("SELECT last_login_ip FROM app_user WHERE user_id=?", userId));
        assertNotNull(fx.queryString("SELECT CAST(last_login_time AS varchar) FROM app_user WHERE user_id=?",
                userId));
        assertEquals(2, fx.count("SELECT count(*) FROM app_auth_log WHERE login_type='EMAIL' "
                + "AND status='0' AND user_id=? AND identifier=?", userId, email));
        assertEquals(0, fx.count("SELECT count(*) FROM app_auth_log WHERE login_type='REGISTER' "
                + "AND identifier=?", email));

        // 停用账号：发码与登录均 403 AUTH-1002 并审计
        String disabled = "sc02-disabled@example.com";
        fx.insertEmailUser(disabled);
        fx.executeUpdate("UPDATE app_user SET status='1' WHERE email=?", disabled);
        MvcResult sendDisabled = fx.postJson("/api/v1/auth/login/email-code/code", Map.of("email", disabled));
        assertEquals(403, fx.status(sendDisabled));
        assertEquals("AUTH-1002", fx.body(sendDisabled).path("code").asString());
        MvcResult loginDisabled = fx.postJson("/api/v1/auth/login/email-code", Map.of(
                "email", disabled, "code", "123456", "deviceOs", "IOS",
                "deviceModel", "iPhone16", "appVersion", "1.2.0"));
        assertEquals(403, fx.status(loginDisabled));
        assertEquals("AUTH-1002", fx.body(loginDisabled).path("code").asString());

        // 已注销账号（del_flag='2'）：发码 403 AUTH-1002
        String deleted = "sc02-deleted@example.com";
        fx.insertEmailUser(deleted);
        fx.executeUpdate("UPDATE app_user SET del_flag='2' WHERE email=?", deleted);
        MvcResult sendDeleted = fx.postJson("/api/v1/auth/login/email-code/code", Map.of("email", deleted));
        assertEquals(403, fx.status(sendDeleted));
        assertEquals("AUTH-1002", fx.body(sendDeleted).path("code").asString());
        assertEquals(3, fx.count("SELECT count(*) FROM app_auth_log WHERE status='1' "
                + "AND fail_reason='AUTH-1002' AND identifier IN (?, ?)", disabled, deleted));
    }

    @Test
    void sc03EmailCodeSingleUseAndWrongCodeDestroysIt() throws Exception
    {
        String email = "sc03-code@example.com";
        long userId = fx.insertEmailUser(email);
        MvcResult send = fx.postJson("/api/v1/auth/login/email-code/code", Map.of("email", email));
        assertEquals(200, fx.status(send));
        assertEquals(1, fx.count("SELECT count(*) FROM app_email_send_log WHERE email=? "
                + "AND scene='LOGIN_BY_CODE' AND status='0'", email));
        String code = fx.latestCode(email);

        MvcResult ok = fx.postJson("/api/v1/auth/login/email-code", Map.of(
                "email", email, "code", code, "deviceOs", "ANDROID", "deviceModel", "Pixel9",
                "appVersion", "1.2.1"));
        assertEquals(200, fx.status(ok));
        JsonNode data = fx.okData(ok);
        assertEquals(email, data.path("user").path("email").asString());
        assertEquals(userId, data.path("user").path("userId").asLong());
        assertFalse(data.path("accessToken").asString().isBlank());

        // 同一验证码再次使用已被原子销毁 → AUTH-1004
        MvcResult replay = fx.postJson("/api/v1/auth/login/email-code", Map.of(
                "email", email, "code", code, "deviceOs", "ANDROID", "deviceModel", "Pixel9",
                "appVersion", "1.2.1"));
        assertEquals(400, fx.status(replay));
        assertEquals("AUTH-1004", fx.body(replay).path("code").asString());
        assertEquals(1, fx.count("SELECT count(*) FROM app_auth_log WHERE login_type='EMAIL' "
                + "AND status='0' AND user_id=?", userId));

        // 错误验证码同样原子销毁当前验证码：随后提交正确码也不可用
        String wrongEmail = "sc03-wrong@example.com";
        fx.insertEmailUser(wrongEmail);
        assertEquals(200, fx.status(fx.postJson("/api/v1/auth/login/email-code/code",
                Map.of("email", wrongEmail))));
        String realCode = fx.latestCode(wrongEmail);
        MvcResult wrong = fx.postJson("/api/v1/auth/login/email-code", Map.of(
                "email", wrongEmail, "code", wrongCode(realCode), "deviceOs", "IOS",
                "deviceModel", "iPhone16", "appVersion", "1.2.0"));
        assertEquals(400, fx.status(wrong));
        assertEquals("AUTH-1004", fx.body(wrong).path("code").asString());
        MvcResult afterDestroyed = fx.postJson("/api/v1/auth/login/email-code", Map.of(
                "email", wrongEmail, "code", realCode, "deviceOs", "IOS",
                "deviceModel", "iPhone16", "appVersion", "1.2.0"));
        assertEquals(400, fx.status(afterDestroyed));
        assertEquals("AUTH-1004", fx.body(afterDestroyed).path("code").asString());
        assertEquals(0, fx.count("SELECT count(*) FROM app_auth_log WHERE status='0' AND identifier=?",
                wrongEmail));
        // 验证码失败不会产生账号
        assertEquals(0, fx.count("SELECT count(*) FROM app_user WHERE email=?",
                "sc03-unknown@example.com"));
    }

    @Test
    void sc04LogoutClearsOnlyCurrentDevice() throws Exception
    {
        String email = "sc04-logout@example.com";
        long userId = fx.insertEmailUser(email);
        JsonNode deviceA = fx.loginEmailCode(email, "IOS", "iPhone16");
        JsonNode deviceB = fx.loginEmailCode(email, "ANDROID", "Pixel9");
        String tokenA = deviceA.path("accessToken").asString();
        String tokenB = deviceB.path("accessToken").asString();
        String sidA = fx.jwtTokenProvider.parse(tokenA).sid();
        String sidB = fx.jwtTokenProvider.parse(tokenB).sid();
        assertNotEquals(sidA, sidB);
        assertEquals(200, fx.status(fx.get("/api/v1/auth/me", tokenA)));
        assertEquals(200, fx.status(fx.get("/api/v1/auth/me", tokenB)));

        MvcResult logout = fx.postJson("/api/v1/auth/logout", "{}", tokenA);
        assertEquals(200, fx.status(logout));
        assertEquals("0", fx.body(logout).path("code").asString());

        MvcResult meA = fx.get("/api/v1/auth/me", tokenA);
        assertEquals(401, fx.status(meA));
        assertEquals("AUTH-1016", fx.body(meA).path("code").asString());
        assertEquals(200, fx.status(fx.get("/api/v1/auth/me", tokenB)));
        assertFalse(Boolean.TRUE.equals(fx.redis.hasKey(fx.keys.session(sidA))));
        assertTrue(Boolean.TRUE.equals(fx.redis.hasKey(fx.keys.session(sidB))));
        assertEquals(1, fx.count("SELECT count(*) FROM app_auth_log WHERE login_type='LOGOUT' "
                + "AND status='0' AND user_id=? AND identifier=? AND ipaddr=?",
                userId, email, TestFixtures.CLIENT_IP));
        // 登出设备 Refresh Token 随会话一并清理
        MvcResult refreshA = fx.postJson("/api/v1/auth/token/refresh",
                Map.of("refreshToken", deviceA.path("refreshToken").asString()));
        assertEquals(401, fx.status(refreshA));
        assertEquals("AUTH-1006", fx.body(refreshA).path("code").asString());
    }

    @Test
    void sc05RefreshRotatesAndReplayRevokesOnlyCurrentDevice() throws Exception
    {
        String email = "sc05-refresh@example.com";
        fx.insertEmailUser(email);
        JsonNode deviceA = fx.loginEmailCode(email, "IOS", "iPhone16");
        JsonNode deviceB = fx.loginEmailCode(email, "ANDROID", "Pixel9");
        String tokenA = deviceA.path("accessToken").asString();
        String refreshA = deviceA.path("refreshToken").asString();
        String tokenB = deviceB.path("accessToken").asString();
        String sidA = fx.jwtTokenProvider.parse(tokenA).sid();

        MvcResult refreshed = fx.postJson("/api/v1/auth/token/refresh", Map.of("refreshToken", refreshA));
        assertEquals(200, fx.status(refreshed));
        JsonNode rotated = fx.okData(refreshed);
        String newAccessA = rotated.path("accessToken").asString();
        String newRefreshA = rotated.path("refreshToken").asString();
        assertNotEquals(tokenA, newAccessA);
        assertNotEquals(refreshA, newRefreshA);
        assertEquals(sidA, fx.jwtTokenProvider.parse(newAccessA).sid());
        assertEquals(200, fx.status(fx.get("/api/v1/auth/me", newAccessA)));

        // 旧 Refresh Token 重放 → 401 AUTH-1007，仅吊销设备 A，设备 B 保持在线
        MvcResult replay = fx.postJson("/api/v1/auth/token/refresh", Map.of("refreshToken", refreshA));
        assertEquals(401, fx.status(replay));
        assertEquals("AUTH-1007", fx.body(replay).path("code").asString());
        MvcResult revokedA = fx.get("/api/v1/auth/me", newAccessA);
        assertEquals(401, fx.status(revokedA));
        assertEquals("AUTH-1016", fx.body(revokedA).path("code").asString());
        // 新 Refresh Token 随会话吊销一并不可用
        MvcResult afterReplay = fx.postJson("/api/v1/auth/token/refresh", Map.of("refreshToken", newRefreshA));
        assertEquals(401, fx.status(afterReplay));
        assertEquals("AUTH-1006", fx.body(afterReplay).path("code").asString());
        assertFalse(Boolean.TRUE.equals(fx.redis.hasKey(fx.keys.session(sidA))));
        assertEquals(200, fx.status(fx.get("/api/v1/auth/me", tokenB)));
    }

    @Test
    void sc07ConsentGateBlocksUntilAgreedAndReBlocksAfterWithdraw() throws Exception
    {
        String email = "sc07-consent@example.com";
        long userId = fx.insertUser(email, null, "EMAIL", "2025.01.1");
        JsonNode login = fx.loginEmailCode(email, "IOS", "iPhone16");
        assertTrue(login.path("user").path("needConsent").asBoolean());
        String token = login.path("accessToken").asString();
        String sid = fx.jwtTokenProvider.parse(token).sid();

        // needConsent=true：仅 /consent、/logout、/account/delete 放行，其余受保护接口 403 AUTH-1003
        MvcResult me = fx.get("/api/v1/auth/me", token);
        assertEquals(403, fx.status(me));
        assertEquals("AUTH-1003", fx.body(me).path("code").asString());
        MvcResult sessions = fx.get("/api/v1/auth/sessions", token);
        assertEquals(403, fx.status(sessions));
        assertEquals("AUTH-1003", fx.body(sessions).path("code").asString());
        MvcResult kick = fx.delete("/api/v1/auth/sessions/" + sid, token);
        assertEquals(403, fx.status(kick));
        assertEquals("AUTH-1003", fx.body(kick).path("code").asString());

        // AGREE 必须匹配当前生效版本，错误版本仍被拒绝
        MvcResult wrongVersion = fx.postJson("/api/v1/auth/consent",
                Map.of("policyVersion", "2025.01.1", "action", "AGREE"), token);
        assertEquals(403, fx.status(wrongVersion));
        assertEquals("AUTH-1003", fx.body(wrongVersion).path("code").asString());

        MvcResult agreed = fx.postJson("/api/v1/auth/consent",
                Map.of("policyVersion", TestFixtures.POLICY_VERSION, "action", "AGREE"), token);
        assertEquals(200, fx.status(agreed));
        JsonNode agreedData = fx.okData(agreed);
        assertEquals(TestFixtures.POLICY_VERSION, agreedData.path("privacyVersion").asString());
        assertFalse(agreedData.path("privacyAgreedAt").isNull());
        assertEquals(1, fx.count("SELECT count(*) FROM app_consent_log WHERE user_id=? "
                + "AND policy_version=? AND action='AGREE'", userId, TestFixtures.POLICY_VERSION));

        MvcResult afterAgree = fx.get("/api/v1/auth/me", token);
        assertEquals(200, fx.status(afterAgree));
        assertFalse(fx.body(afterAgree).path("data").path("needConsent").asBoolean());
        assertEquals(TestFixtures.POLICY_VERSION,
                fx.body(afterAgree).path("data").path("privacyVersion").asString());

        // WITHDRAW 清空同意状态并立即重新触发门禁；/logout 仍放行
        MvcResult withdrawn = fx.postJson("/api/v1/auth/consent",
                Map.of("policyVersion", TestFixtures.POLICY_VERSION, "action", "WITHDRAW"), token);
        assertEquals(200, fx.status(withdrawn));
        assertTrue(fx.body(withdrawn).path("data").path("privacyVersion").isNull());
        assertNull(fx.queryString("SELECT privacy_version FROM app_user WHERE user_id=?", userId));
        assertEquals(1, fx.count("SELECT count(*) FROM app_consent_log WHERE user_id=? AND action='WITHDRAW'",
                userId));
        MvcResult afterWithdraw = fx.get("/api/v1/auth/me", token);
        assertEquals(403, fx.status(afterWithdraw));
        assertEquals("AUTH-1003", fx.body(afterWithdraw).path("code").asString());
        assertEquals(200, fx.status(fx.postJson("/api/v1/auth/logout", "{}", token)));
    }

    @Test
    void sc08DeleteReleasesEmailAndAllowsAutoRegisterAgain() throws Exception
    {
        String email = "sc08-delete@example.com";
        long userId = fx.insertEmailUser(email);
        String userNo = fx.queryString("SELECT user_no FROM app_user WHERE user_id=?", userId);
        JsonNode deviceA = fx.loginEmailCode(email, "IOS", "iPhone16");
        JsonNode deviceB = fx.loginEmailCode(email, "ANDROID", "Pixel9");
        String tokenA = deviceA.path("accessToken").asString();
        String tokenB = deviceB.path("accessToken").asString();

        // 密码错误：401 AUTH-1001，账号不受影响
        MvcResult wrong = fx.postJson("/api/v1/auth/account/delete",
                Map.of("password", "WrongPass123"), tokenA);
        assertEquals(401, fx.status(wrong));
        assertEquals("AUTH-1001", fx.body(wrong).path("code").asString());
        assertEquals("0", fx.queryString("SELECT del_flag FROM app_user WHERE user_id=?", userId));

        MvcResult deleted = fx.postJson("/api/v1/auth/account/delete",
                Map.of("password", TestFixtures.PASSWORD), tokenA);
        assertEquals(200, fx.status(deleted));
        assertEquals("0", fx.body(deleted).path("code").asString());

        // 软删 + 邮箱占位释放唯一约束 + 同意撤回/删除审计留痕
        assertEquals("2", fx.queryString("SELECT del_flag FROM app_user WHERE user_id=?", userId));
        assertNotNull(fx.queryString("SELECT CAST(deleted_at AS varchar) FROM app_user WHERE user_id=?", userId));
        String tombstone = fx.queryString("SELECT email FROM app_user WHERE user_id=?", userId);
        assertNotNull(tombstone);
        assertTrue(tombstone.startsWith("deleted+" + userNo + "@"), tombstone);
        assertTrue(tombstone.endsWith("@example.com"), tombstone);
        assertEquals(1, fx.count("SELECT count(*) FROM app_auth_log WHERE login_type='DELETE' "
                + "AND status='0' AND user_id=? AND identifier=?", userId, email));
        assertEquals(1, fx.count("SELECT count(*) FROM app_consent_log WHERE user_id=? "
                + "AND action='WITHDRAW'", userId));

        // 全端令牌失效
        assertEquals(401, fx.status(fx.get("/api/v1/auth/me", tokenA)));
        assertEquals(401, fx.status(fx.get("/api/v1/auth/me", tokenB)));
        MvcResult refreshB = fx.postJson("/api/v1/auth/token/refresh",
                Map.of("refreshToken", deviceB.path("refreshToken").asString()));
        assertEquals(401, fx.status(refreshB));
        assertEquals("AUTH-1006", fx.body(refreshB).path("code").asString());

        // 原邮箱再次验证码登录：自动注册新账号，user_id / user_no 不复用
        JsonNode reLoggedIn = fx.loginEmailCode(email, "IOS", "iPhone16");
        long newUserId = reLoggedIn.path("user").path("userId").asLong();
        assertTrue(newUserId > 0);
        assertNotEquals(userId, newUserId);
        assertTrue(reLoggedIn.path("user").path("needConsent").asBoolean());
        String newUserNo = fx.queryString("SELECT user_no FROM app_user WHERE user_id=?", newUserId);
        assertNotEquals(userNo, newUserNo);
        assertEquals(1, fx.count("SELECT count(*) FROM app_user WHERE email=? AND del_flag='0'", email));
    }

    @Test
    void sc09CrossEndTokenAndMissingTokenAreRejected() throws Exception
    {
        // B 端静态密钥令牌（aud=tymo-admin-api）访问 C 端接口必须 401 AUTH-1016
        String bEndToken = JwtUtils.createToken(Map.of(
                "iss", "tymo-admin-api",
                "aud", "tymo-admin-api",
                "sub", "366648",
                "jti", UUID.randomUUID().toString(),
                "sid", UUID.randomUUID().toString(),
                "userNo", "b1c2d3e4f5a6478899aabbccddeeff00",
                "typ", "access",
                "ver", 1,
                "exp", Date.from(Instant.now().plusSeconds(3600))));
        MvcResult bEnd = fx.get("/api/v1/auth/me", bEndToken);
        assertEquals(401, fx.status(bEnd));
        assertEquals("AUTH-1016", fx.body(bEnd).path("code").asString());
        assertTrue(fx.body(bEnd).path("data").isNull());

        // 缺失/畸形 Authorization
        MvcResult missing = fx.get("/api/v1/auth/me", null);
        assertEquals(401, fx.status(missing));
        assertEquals("AUTH-1016", fx.body(missing).path("code").asString());
        MvcResult malformed = fx.postJson("/api/v1/auth/logout", "{}");
        assertEquals(401, fx.status(malformed));
        assertEquals("AUTH-1016", fx.body(malformed).path("code").asString());

        // 已下线的注册/密码登录端点已移除：请求不再命中任何处理器（404）
        for (String removed : new String[] {
                "/api/v1/auth/register/email-code", "/api/v1/auth/register", "/api/v1/auth/login/password"})
        {
            MvcResult legacy = fx.postJson(removed, Map.of("email", "sc09@example.com"));
            assertEquals(404, fx.status(legacy), removed);
        }
    }

    @Test
    void sc10RateLimitBlacklistAndMailUnavailableAreEnforced() throws Exception
    {
        // 60s 冷却：同一邮箱第二次发码 429 AUTH-1005，且不产生第二封发信日志
        String limited = "sc10-limit@example.com";
        assertEquals(200, fx.status(fx.postJson("/api/v1/auth/login/email-code/code",
                Map.of("email", limited))));
        MvcResult tooFast = fx.postJson("/api/v1/auth/login/email-code/code", Map.of("email", limited));
        assertEquals(429, fx.status(tooFast));
        assertEquals("AUTH-1005", fx.body(tooFast).path("code").asString());
        assertEquals(1, fx.count("SELECT count(*) FROM app_email_send_log WHERE email=?", limited));

        // SNS 硬退信黑名单：发码返回 400 AUTH-1015
        String blocked = "sc10-blocked@example.com";
        fx.emailBlacklist.block(blocked, "BOUNCE");
        MvcResult blockedResponse = fx.postJson("/api/v1/auth/login/email-code/code",
                Map.of("email", blocked));
        assertEquals(400, fx.status(blockedResponse));
        assertEquals("AUTH-1015", fx.body(blockedResponse).path("code").asString());
        assertFalse(fx.mails.containsKey(blocked));

        // SES 不可用：503 AUTH-1017，发信失败日志落库
        String mailDown = "sc10-maildown@example.com";
        fx.sesFail = true;
        MvcResult unavailable = fx.postJson("/api/v1/auth/login/email-code/code", Map.of("email", mailDown));
        assertEquals(503, fx.status(unavailable));
        assertEquals("AUTH-1017", fx.body(unavailable).path("code").asString());
        assertEquals(1, fx.count("SELECT count(*) FROM app_email_send_log WHERE email=? "
                + "AND scene='LOGIN_BY_CODE' AND status='1' AND fail_reason='SES_UNAVAILABLE'", mailDown));
    }

    private static String wrongCode(String code)
    {
        char first = code.charAt(0);
        char replacement = first == '9' ? '0' : (char) (first + 1);
        return replacement + code.substring(1);
    }
}
