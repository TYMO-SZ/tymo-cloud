package com.tymo.app.service;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.nullable;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import java.io.InputStream;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.Savepoint;
import java.time.Instant;
import java.time.LocalDateTime;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import jakarta.servlet.http.HttpServletRequest;
import org.apache.ibatis.builder.xml.XMLMapperBuilder;
import org.apache.ibatis.datasource.unpooled.UnpooledDataSource;
import org.apache.ibatis.mapping.Environment;
import org.apache.ibatis.session.Configuration;
import org.apache.ibatis.session.SqlSession;
import org.apache.ibatis.session.SqlSessionFactory;
import org.apache.ibatis.session.SqlSessionFactoryBuilder;
import org.apache.ibatis.transaction.jdbc.JdbcTransactionFactory;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.data.redis.connection.lettuce.LettuceConnectionFactory;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.transaction.support.SimpleTransactionStatus;
import org.springframework.transaction.support.TransactionOperations;
import com.tymo.app.config.JwtProperties;
import com.tymo.app.controller.AuthController;
import com.tymo.app.controller.SessionController;
import com.tymo.app.domain.AuthErrorCode;
import com.tymo.app.domain.AuthException;
import com.tymo.app.domain.LoginType;
import com.tymo.app.domain.entity.AppUser;
import com.tymo.app.dto.request.LoginEmailCodeCodeRequest;
import com.tymo.app.dto.request.LoginEmailCodeRequest;
import com.tymo.app.dto.request.TokenRefreshRequest;
import com.tymo.app.dto.response.ApiResponse;
import com.tymo.app.dto.response.AuthResultVO;
import com.tymo.app.dto.response.AuthTokenVO;
import com.tymo.app.dto.response.SessionVO;
import com.tymo.app.dto.response.UserVO;
import com.tymo.app.mapper.AppAuthLogMapper;
import com.tymo.app.mapper.AppConsentLogMapper;
import com.tymo.app.mapper.AppEmailSendLogMapper;
import com.tymo.app.mapper.AppPrivacyPolicyMapper;
import com.tymo.app.mapper.AppUserMapper;
import com.tymo.app.security.AuthContext;
import com.tymo.app.security.AuthInterceptor;
import com.tymo.app.security.CryptoService;
import com.tymo.app.security.JwtTokenProvider;
import com.tymo.app.security.RateLimiter;
import com.tymo.app.security.TestSecurityKeys;
import com.tymo.app.support.AuditRecorder;
import com.tymo.app.support.DeviceInfo;
import com.tymo.app.support.EmailBlacklist;
import com.tymo.app.support.RedisKeyFactory;
import com.tymo.app.support.SesMailSender;
import com.tymo.app.support.VerifyCodeMailTemplate;

/**
 * T13 验收：令牌刷新、单设备登出与 /me（SC-4、SC-5、SC-7）。
 * <p>
 * 使用本地 PostgreSQL（单连接 + 事务回滚）与本地 Redis（随机键前缀）做真实验证；测后无残留。
 *
 * @author tymo
 */
class SessionControllerTest
{
    private static final String POLICY_VERSION = "2026.12.1";
    private static final String PASSWORD = "Tymo#Pass2026";
    private static final String DB_URL = System.getenv().getOrDefault(
            "AUTH_TEST_DB_URL", "jdbc:postgresql://localhost:5432/ry_cloud");
    private static final String DB_USER = System.getenv("AUTH_TEST_DB_USER");
    private static final String DB_PASSWORD = System.getenv("AUTH_TEST_DB_PASSWORD");

    private final String email = "t13-" + UUID.randomUUID().toString().substring(0, 12) + "@example.com";
    private final Map<String, com.tymo.app.support.VerifyCodeMailTemplate.MailContent> mails = new HashMap<>();
    private static final Pattern OTP_IN_TEXT = Pattern.compile("验证码：([0-9]{6})");

    private LettuceConnectionFactory connectionFactory;
    private StringRedisTemplate redis;
    private RedisKeyFactory keys;
    private Connection conn;
    private AutoCloseable dbSession;
    private SqlSession sqlSession;
    private AuthService authService;
    private SessionController sessionController;
    private AuthController authController;
    private SessionService sessionService;
    private JwtTokenProvider jwtTokenProvider;
    private CryptoService cryptoService;
    private PrivacyPolicyService privacyPolicyService;
    private AppUserMapper userMapper;
    private String prefix;

    @BeforeEach
    void setUp() throws Exception
    {
        AuthContext.clear();
        prefix = RedisKeyFactory.DEFAULT_PREFIX + "test:" + UUID.randomUUID() + ":";
        connectionFactory = new LettuceConnectionFactory("127.0.0.1", 6379);
        connectionFactory.afterPropertiesSet();
        redis = new StringRedisTemplate(connectionFactory);
        redis.afterPropertiesSet();
        keys = new RedisKeyFactory(prefix);

        conn = DriverManager.getConnection(DB_URL, DB_USER, DB_PASSWORD);
        conn.setAutoCommit(false);
        Configuration configuration = new Configuration(
                new Environment("t13-test", new JdbcTransactionFactory(),
                        new UnpooledDataSource("org.postgresql.Driver", DB_URL, DB_USER, DB_PASSWORD)));
        loadMapper(configuration, "mapper/app/AppUserMapper.xml");
        loadMapper(configuration, "mapper/app/AppPrivacyPolicyMapper.xml");
        loadMapper(configuration, "mapper/app/AppAuthLogMapper.xml");
        loadMapper(configuration, "mapper/app/AppConsentLogMapper.xml");
        loadMapper(configuration, "mapper/app/AppEmailSendLogMapper.xml");
        SqlSessionFactory factory = new SqlSessionFactoryBuilder().build(configuration);
        sqlSession = factory.openSession(conn);
        dbSession = sqlSession;

        userMapper = sqlSession.getMapper(AppUserMapper.class);
        AppPrivacyPolicyMapper policyMapper = sqlSession.getMapper(AppPrivacyPolicyMapper.class);
        AppAuthLogMapper authLogMapper = sqlSession.getMapper(AppAuthLogMapper.class);
        AppConsentLogMapper consentLogMapper = sqlSession.getMapper(AppConsentLogMapper.class);
        AppEmailSendLogMapper sendLogMapper = sqlSession.getMapper(AppEmailSendLogMapper.class);
        insertCurrentPolicy(policyMapper);

        JwtProperties props = TestSecurityKeys.newProperties();
        CryptoService cryptoService = new CryptoService(props);
        this.cryptoService = cryptoService;
        insertUser(cryptoService.hashPassword(PASSWORD));
        jwtTokenProvider = new JwtTokenProvider(props);
        RateLimiter rateLimiter = new RateLimiter(redis, keys);
        SesMailSender sesMailSender = mock(SesMailSender.class);
        when(sesMailSender.send(anyString(), nullable(com.tymo.app.support.VerifyCodeMailTemplate.MailContent.class),
                nullable(String.class)))
                .thenAnswer(invocation -> {
                    String to = invocation.getArgument(0);
                    com.tymo.app.support.VerifyCodeMailTemplate.MailContent content = invocation.getArgument(1);
                    mails.put(to.trim().toLowerCase(Locale.ROOT), content);
                    return new SesMailSender.SendResult(
                            invocation.getArgument(2), "ses-message-" + UUID.randomUUID(), 1);
                });

        AuditRecorder auditRecorder = new AuditRecorder(authLogMapper, consentLogMapper);
        EmailCodeService emailCodeService = new EmailCodeService(redis, keys, cryptoService,
                rateLimiter, sesMailSender, new EmailBlacklist(redis, keys), sendLogMapper);
        privacyPolicyService = new PrivacyPolicyService(policyMapper);
        sessionService = new SessionService(redis, jwtTokenProvider, keys);
        TransactionOperations txOps = new TransactionOperations()
        {
            @Override
            public <T> T execute(org.springframework.transaction.support.TransactionCallback<T> action)
            {
                Savepoint savepoint;
                try
                {
                    savepoint = conn.setSavepoint();
                }
                catch (Exception e)
                {
                    throw new IllegalStateException("Failed to create transaction savepoint", e);
                }
                try
                {
                    return action.doInTransaction(new SimpleTransactionStatus());
                }
                catch (RuntimeException e)
                {
                    try
                    {
                        conn.rollback(savepoint);
                    }
                    catch (Exception rollbackError)
                    {
                        e.addSuppressed(rollbackError);
                    }
                    throw e;
                }
            }
        };
        authService = new AuthService(userMapper, emailCodeService,
                privacyPolicyService, sessionService, auditRecorder, txOps);
        authController = new AuthController(authService,
                new ConsentService(userMapper, privacyPolicyService, auditRecorder, txOps));
        sessionController = new SessionController(sessionService, authService);
    }

    @AfterEach
    void tearDown() throws Exception
    {
        AuthContext.clear();
        if (conn != null && !conn.isClosed())
        {
            conn.rollback();
        }
        if (dbSession != null)
        {
            dbSession.close();
        }
        if (conn != null && !conn.isClosed())
        {
            conn.close();
        }
        if (redis != null)
        {
            Set<String> testKeys = redis.keys(prefix + "*");
            if (testKeys != null && !testKeys.isEmpty())
            {
                redis.delete(testKeys);
            }
        }
        if (connectionFactory != null)
        {
            connectionFactory.destroy();
        }
    }

    @Test
    void refreshRotatesTokensAndReplayRevokesOnlyCurrentDevice() throws Exception
    {
        AuthResultVO deviceA = login("IOS", "iPhone16", "1.2.0");
        AuthResultVO deviceB = login("ANDROID", "Pixel9", "1.2.1");
        assertNotEquals(deviceA.refreshToken(), deviceB.refreshToken());

        ApiResponse<AuthTokenVO> refreshed = sessionController.refresh(
                new TokenRefreshRequest(deviceA.refreshToken()));
        assertEquals(ApiResponse.OK_CODE, refreshed.getCode());
        AuthTokenVO rotated = refreshed.getData();
        assertEquals(jwtTokenProvider.parse(deviceA.accessToken()).sid(), rotated.sid());
        assertNotEquals(deviceA.refreshToken(), rotated.refreshToken());
        assertDoesNotThrow(() -> sessionService.assertSessionValid(
                jwtTokenProvider.parse(rotated.accessToken())));

        // 旧 RT 重放仅吊销设备 A，设备 B 不受影响
        assertEquals(AuthErrorCode.AUTH_1007, assertThrows(AuthException.class, () -> sessionController
                .refresh(new TokenRefreshRequest(deviceA.refreshToken()))).getErrorCode());
        assertEquals(AuthErrorCode.AUTH_1016, assertThrows(AuthException.class, () -> sessionService
                .assertSessionValid(jwtTokenProvider.parse(rotated.accessToken()))).getErrorCode());
        assertDoesNotThrow(() -> sessionService.assertSessionValid(
                jwtTokenProvider.parse(deviceB.accessToken())));
    }

    @Test
    void refreshWithInvalidTokenReturnsAuth1006()
    {
        assertEquals(AuthErrorCode.AUTH_1006, assertThrows(AuthException.class, () -> sessionController
                .refresh(new TokenRefreshRequest("rt_v1.invalid.payload"))).getErrorCode());
    }

    @Test
    void logoutClearsOnlyCurrentDeviceAndWritesAudit() throws Exception
    {
        AuthResultVO deviceA = login("IOS", "iPhone16", "1.2.0");
        AuthResultVO deviceB = login("ANDROID", "Pixel9", "1.2.1");
        JwtTokenProvider.AccessTokenClaims claimsA = jwtTokenProvider.parse(deviceA.accessToken());
        JwtTokenProvider.AccessTokenClaims claimsB = jwtTokenProvider.parse(deviceB.accessToken());
        AuthContext.set(new AuthContext.AuthenticatedUser(
                claimsA.userId(), claimsA.userNo(), claimsA.sid(), claimsA.jti(), claimsA.ver()));

        MockHttpServletRequest http = request("203.0.113.20, 10.0.0.1");
        assertEquals(ApiResponse.OK_CODE, sessionController.logout(http).getCode());
        assertEquals(AuthErrorCode.AUTH_1016, assertThrows(AuthException.class,
                () -> sessionService.assertSessionValid(claimsA)).getErrorCode());
        assertDoesNotThrow(() -> sessionService.assertSessionValid(claimsB));
        assertEquals(1, count("SELECT count(*) FROM app_auth_log WHERE login_type='LOGOUT' "
                + "AND status='0' AND identifier=? AND ipaddr='203.0.113.20'", email));
    }

    @Test
    void meReturnsProfileAndNeedConsentFlag() throws Exception
    {
        AuthResultVO result = login("IOS", "iPhone16", "1.2.0");
        JwtTokenProvider.AccessTokenClaims claims = jwtTokenProvider.parse(result.accessToken());
        AuthContext.set(new AuthContext.AuthenticatedUser(
                claims.userId(), claims.userNo(), claims.sid(), claims.jti(), claims.ver()));

        ApiResponse<UserVO> response = sessionController.me();
        assertEquals(ApiResponse.OK_CODE, response.getCode());
        assertNotNull(response.getTraceId());
        UserVO me = response.getData();
        assertEquals(email, me.email());
        assertEquals(result.user().userNo(), me.userNo());
        assertEquals("0", me.status());
        assertEquals(POLICY_VERSION, me.privacyVersion());
        assertFalse(me.needConsent());

        executeUpdate("UPDATE app_user SET privacy_version='2025.01.1' WHERE email=?", email);
        sqlSession.clearCache();
        assertTrue(sessionController.me().getData().needConsent());
    }

    @Test
    void meRejectsDisabledAccountAndMissingContext()
    {
        assertEquals(AuthErrorCode.AUTH_1016, assertThrows(AuthException.class,
                () -> sessionController.me()).getErrorCode());
        assertEquals(AuthErrorCode.AUTH_1016, assertThrows(AuthException.class,
                () -> sessionController.logout(request("203.0.113.20"))).getErrorCode());

        AuthContext.set(new AuthContext.AuthenticatedUser(999999L, "no-such-user",
                UUID.randomUUID().toString(), UUID.randomUUID().toString(), 1L));
        assertEquals(AuthErrorCode.AUTH_1002, assertThrows(AuthException.class,
                () -> sessionController.me()).getErrorCode());
    }

    @Test
    void interceptorProtectsMeAndLogoutAndHonorsNeedConsentGate() throws Exception
    {
        AuthResultVO result = login("IOS", "iPhone16", "1.2.0");
        AuthInterceptor interceptor = new AuthInterceptor(jwtTokenProvider, sessionService,
                userId -> false);
        MockHttpServletRequest meRequest = bearer("/api/v1/auth/me", result.accessToken());
        assertTrue(interceptor.preHandle(meRequest, new org.springframework.mock.web.MockHttpServletResponse(),
                new org.springframework.web.method.HandlerMethod(new Object(),
                        SessionController.class.getMethod("me"))));
        try
        {
            assertEquals(email, sessionController.me().getData().email());
        }
        finally
        {
            interceptor.afterCompletion(meRequest, new org.springframework.mock.web.MockHttpServletResponse(),
                    new org.springframework.web.method.HandlerMethod(new Object(),
                            SessionController.class.getMethod("me")), null);
        }
        assertEquals(null, AuthContext.get(), "请求结束必须清理 ThreadLocal");

        // needConsent=true 时 /me 被拦截，/logout 仍放行
        AuthInterceptor gated = new AuthInterceptor(jwtTokenProvider, sessionService, userId -> true);
        org.springframework.web.method.HandlerMethod meHandler = new org.springframework.web.method.HandlerMethod(
                new Object(), SessionController.class.getMethod("me"));
        AuthException ex = assertThrows(AuthException.class, () -> gated.preHandle(
                bearer("/api/v1/auth/me", result.accessToken()),
                new org.springframework.mock.web.MockHttpServletResponse(), meHandler));
        assertEquals(AuthErrorCode.AUTH_1003, ex.getErrorCode());

        org.springframework.web.method.HandlerMethod logoutHandler =
                new org.springframework.web.method.HandlerMethod(new Object(),
                        SessionController.class.getMethod("logout", HttpServletRequest.class));
        assertTrue(gated.preHandle(bearer("/api/v1/auth/logout", result.accessToken()),
                new org.springframework.mock.web.MockHttpServletResponse(), logoutHandler));
        gated.afterCompletion(bearer("/api/v1/auth/logout", result.accessToken()),
                new org.springframework.mock.web.MockHttpServletResponse(), logoutHandler, null);
    }

    @Test
    void listSessionsReturnsOwnedDevicesSortedWithCurrentFlag() throws Exception
    {
        AuthResultVO deviceA = login("IOS", "iPhone16", "1.2.0");
        AuthResultVO deviceB = login("ANDROID", "Pixel9", "1.2.1");
        JwtTokenProvider.AccessTokenClaims claimsA = jwtTokenProvider.parse(deviceA.accessToken());
        JwtTokenProvider.AccessTokenClaims claimsB = jwtTokenProvider.parse(deviceB.accessToken());
        long uid = claimsA.userId();
        assertEquals(uid, claimsB.userId());
        String sidA = claimsA.sid();
        String sidB = claimsB.sid();

        // 另一用户会话不得出现在列表中
        AppUser other = new AppUser();
        other.setUserId(uid + 1000);
        other.setUserNo("other-user-no");
        AuthTokenVO otherTokens = sessionService.createSession(other, LoginType.EMAIL,
                new DeviceInfo("IOS", "iPad", "1.1.0", "198.51.100.9"));

        // 固定活跃时间以验证倒序排序（设备 B 更新）
        redis.opsForHash().put(keys.session(sidA), "lastActiveAt", "2026-12-01T08:00:00Z");
        redis.opsForHash().put(keys.session(sidB), "lastActiveAt", "2026-12-02T09:30:00Z");

        AuthContext.set(new AuthContext.AuthenticatedUser(
                uid, claimsA.userNo(), sidA, claimsA.jti(), claimsA.ver()));
        ApiResponse<List<SessionVO>> response = sessionController.sessions();
        assertEquals(ApiResponse.OK_CODE, response.getCode());
        List<SessionVO> sessions = response.getData();
        assertEquals(2, sessions.size());

        assertEquals(sidB, sessions.get(0).sid());
        assertEquals("ANDROID", sessions.get(0).deviceOs());
        assertEquals("Pixel9", sessions.get(0).deviceModel());
        assertEquals("1.2.1", sessions.get(0).appVersion());
        assertEquals("203.0.113.20", sessions.get(0).ipaddr());
        assertEquals(Instant.parse("2026-12-02T09:30:00Z"), sessions.get(0).lastActiveAt());
        assertFalse(sessions.get(0).current());

        assertEquals(sidA, sessions.get(1).sid());
        assertEquals("IOS", sessions.get(1).deviceOs());
        assertEquals("iPhone16", sessions.get(1).deviceModel());
        assertEquals("1.2.0", sessions.get(1).appVersion());
        assertTrue(sessions.get(1).current());
        assertFalse(sessions.stream().anyMatch(s -> otherTokens.sid().equals(s.sid())));
    }

    @Test
    void listSessionsPrunesStaleAndForeignSetEntries() throws Exception
    {
        AuthResultVO device = login("IOS", "iPhone16", "1.2.0");
        JwtTokenProvider.AccessTokenClaims claims = jwtTokenProvider.parse(device.accessToken());
        long uid = claims.userId();
        String staleSid = UUID.randomUUID().toString();
        redis.opsForSet().add(keys.userSids(uid), staleSid);

        AppUser other = new AppUser();
        other.setUserId(uid + 2000);
        other.setUserNo("other-user-no");
        AuthTokenVO otherTokens = sessionService.createSession(other, LoginType.EMAIL,
                new DeviceInfo("IOS", "iPad", "1.1.0", "198.51.100.9"));
        // 人为污染当前用户集合：他人 sid 与非法 sid 必须被忽略并摘除，且不影响他人会话
        redis.opsForSet().add(keys.userSids(uid), otherTokens.sid(), "not-a-uuid");

        List<SessionVO> sessions = sessionService.listSessions(uid, claims.sid());
        assertEquals(1, sessions.size());
        assertEquals(claims.sid(), sessions.get(0).sid());
        assertTrue(Boolean.TRUE.equals(redis.opsForSet().isMember(keys.userSids(uid), claims.sid())));
        assertFalse(Boolean.TRUE.equals(redis.opsForSet().isMember(keys.userSids(uid), staleSid)));
        assertFalse(Boolean.TRUE.equals(redis.opsForSet().isMember(keys.userSids(uid), otherTokens.sid())));
        assertFalse(Boolean.TRUE.equals(redis.opsForSet().isMember(keys.userSids(uid), "not-a-uuid")));
        assertDoesNotThrow(() -> sessionService.assertSessionValid(
                jwtTokenProvider.parse(otherTokens.accessToken())));
    }

    @Test
    void kickDeviceRevokesOnlyTargetDeviceAndWritesAudit() throws Exception
    {
        AuthResultVO deviceA = login("IOS", "iPhone16", "1.2.0");
        AuthResultVO deviceB = login("ANDROID", "Pixel9", "1.2.1");
        JwtTokenProvider.AccessTokenClaims claimsA = jwtTokenProvider.parse(deviceA.accessToken());
        JwtTokenProvider.AccessTokenClaims claimsB = jwtTokenProvider.parse(deviceB.accessToken());
        AuthContext.set(new AuthContext.AuthenticatedUser(
                claimsB.userId(), claimsB.userNo(), claimsB.sid(), claimsB.jti(), claimsB.ver()));

        ApiResponse<Void> response = sessionController.kick(claimsA.sid(),
                request("198.51.100.77, 10.0.0.1"));
        assertEquals(ApiResponse.OK_CODE, response.getCode());

        // 被踢设备会话与令牌立即失效，当前操作设备保持在线
        assertEquals(AuthErrorCode.AUTH_1016, assertThrows(AuthException.class,
                () -> sessionService.assertSessionValid(claimsA)).getErrorCode());
        assertDoesNotThrow(() -> sessionService.assertSessionValid(claimsB));
        assertEquals(AuthErrorCode.AUTH_1006, assertThrows(AuthException.class, () -> sessionController
                .refresh(new TokenRefreshRequest(deviceA.refreshToken()))).getErrorCode());
        assertFalse(Boolean.TRUE.equals(redis.hasKey(keys.session(claimsA.sid()))));
        assertFalse(Boolean.TRUE.equals(redis.hasKey(
                keys.refreshToken(claimsA.userId(), claimsA.sid()))));
        assertFalse(Boolean.TRUE.equals(redis.opsForSet().isMember(
                keys.userSids(claimsA.userId()), claimsA.sid())));
        assertTrue(Boolean.TRUE.equals(redis.opsForSet().isMember(
                keys.userSids(claimsA.userId()), claimsB.sid())));
        // 目标设备访问令牌 jti 进入黑名单且带 TTL
        assertTrue(Boolean.TRUE.equals(redis.hasKey(keys.blacklist(claimsA.jti()))));
        Long blacklistTtl = redis.getExpire(keys.blacklist(claimsA.jti()));
        assertTrue(blacklistTtl != null && blacklistTtl > 0
                && blacklistTtl <= jwtTokenProvider.getAccessTtlSeconds());
        // 审计：操作者为设备 B，记录 LOGOUT 成功与请求 IP
        assertEquals(1, count("SELECT count(*) FROM app_auth_log WHERE login_type='LOGOUT' "
                + "AND status='0' AND user_id=? AND identifier=? AND ipaddr='198.51.100.77'",
                claimsB.userId(), email));
    }

    @Test
    void kickRejectsForeignOrInvalidSidWithoutSideEffects() throws Exception
    {
        AuthResultVO deviceA = login("IOS", "iPhone16", "1.2.0");
        JwtTokenProvider.AccessTokenClaims claimsA = jwtTokenProvider.parse(deviceA.accessToken());
        AppUser other = new AppUser();
        other.setUserId(claimsA.userId() + 3000);
        other.setUserNo("other-user-no");
        AuthTokenVO otherTokens = sessionService.createSession(other, LoginType.EMAIL,
                new DeviceInfo("IOS", "iPad", "1.1.0", "198.51.100.9"));
        JwtTokenProvider.AccessTokenClaims otherClaims =
                jwtTokenProvider.parse(otherTokens.accessToken());
        AuthContext.set(new AuthContext.AuthenticatedUser(
                claimsA.userId(), claimsA.userNo(), claimsA.sid(), claimsA.jti(), claimsA.ver()));

        assertEquals(AuthErrorCode.AUTH_1006, assertThrows(AuthException.class,
                () -> sessionController.kick(otherClaims.sid(), request("198.51.100.77")))
                .getErrorCode());
        assertEquals(AuthErrorCode.AUTH_1006, assertThrows(AuthException.class,
                () -> sessionController.kick(UUID.randomUUID().toString(), request("198.51.100.77")))
                .getErrorCode());
        assertEquals(AuthErrorCode.AUTH_1006, assertThrows(AuthException.class,
                () -> sessionController.kick("bad:sid*", request("198.51.100.77")))
                .getErrorCode());

        // 他人会话与当前会话均不受影响，未写黑名单；失败审计仅记录错误码与请求用户标识
        assertDoesNotThrow(() -> sessionService.assertSessionValid(otherClaims));
        assertDoesNotThrow(() -> sessionService.assertSessionValid(claimsA));
        assertFalse(Boolean.TRUE.equals(redis.hasKey(keys.blacklist(otherClaims.jti()))));
        assertFalse(Boolean.TRUE.equals(redis.hasKey(keys.blacklist(claimsA.jti()))));
        assertEquals(3, count("SELECT count(*) FROM app_auth_log WHERE login_type='LOGOUT' "
                + "AND status='1' AND fail_reason='AUTH-1006' AND user_id=? AND identifier=?",
                claimsA.userId(), email));
        assertEquals(0, count("SELECT count(*) FROM app_auth_log WHERE identifier LIKE ?",
                "%" + otherClaims.sid() + "%"));
    }

    @Test
    void sessionEndpointsRequireAuthenticationContext()
    {
        assertEquals(AuthErrorCode.AUTH_1016, assertThrows(AuthException.class,
                () -> sessionController.sessions()).getErrorCode());
        assertEquals(AuthErrorCode.AUTH_1016, assertThrows(AuthException.class,
                () -> sessionController.kick(UUID.randomUUID().toString(),
                        request("198.51.100.77"))).getErrorCode());
    }

    @Test
    void interceptorProtectsSessionEndpointsAndHonorsConsentGate() throws Exception
    {
        AuthResultVO result = login("IOS", "iPhone16", "1.2.0");
        JwtTokenProvider.AccessTokenClaims claims = jwtTokenProvider.parse(result.accessToken());
        org.springframework.web.method.HandlerMethod listHandler =
                new org.springframework.web.method.HandlerMethod(new Object(),
                        SessionController.class.getMethod("sessions"));
        org.springframework.web.method.HandlerMethod kickHandler =
                new org.springframework.web.method.HandlerMethod(new Object(),
                        SessionController.class.getMethod("kick", String.class,
                                HttpServletRequest.class));

        AuthInterceptor interceptor = new AuthInterceptor(jwtTokenProvider, sessionService,
                userId -> false);
        MockHttpServletRequest listHttp = new MockHttpServletRequest("GET", "/api/v1/auth/sessions");
        listHttp.addHeader("Authorization", "Bearer " + result.accessToken());
        assertTrue(interceptor.preHandle(listHttp,
                new org.springframework.mock.web.MockHttpServletResponse(), listHandler));
        assertEquals(claims.userId(), AuthContext.get().userId());
        interceptor.afterCompletion(listHttp,
                new org.springframework.mock.web.MockHttpServletResponse(), listHandler, null);

        MockHttpServletRequest kickHttp = new MockHttpServletRequest("DELETE",
                "/api/v1/auth/sessions/" + claims.sid());
        kickHttp.addHeader("Authorization", "Bearer " + result.accessToken());
        assertTrue(interceptor.preHandle(kickHttp,
                new org.springframework.mock.web.MockHttpServletResponse(), kickHandler));
        interceptor.afterCompletion(kickHttp,
                new org.springframework.mock.web.MockHttpServletResponse(), kickHandler, null);

        // needConsent=true 时在线设备接口与踢设备均被门禁拦截（仅 /consent、/logout、/account/delete 放行）
        AuthInterceptor gated = new AuthInterceptor(jwtTokenProvider, sessionService, userId -> true);
        assertEquals(AuthErrorCode.AUTH_1003, assertThrows(AuthException.class, () -> gated.preHandle(
                listHttp, new org.springframework.mock.web.MockHttpServletResponse(), listHandler))
                .getErrorCode());
        assertEquals(AuthErrorCode.AUTH_1003, assertThrows(AuthException.class, () -> gated.preHandle(
                kickHttp, new org.springframework.mock.web.MockHttpServletResponse(), kickHandler))
                .getErrorCode());

        // 未携带令牌一律 AUTH-1016
        assertEquals(AuthErrorCode.AUTH_1016, assertThrows(AuthException.class, () -> interceptor
                .preHandle(new MockHttpServletRequest("GET", "/api/v1/auth/sessions"),
                        new org.springframework.mock.web.MockHttpServletResponse(), listHandler))
                .getErrorCode());
    }

    private AuthResultVO login(String os, String model, String appVersion)
    {
        redis.delete(keys.otpCooldown(com.tymo.app.support.VerifyCodeMailTemplate.Scene.LOGIN_BY_CODE.name(),
                email.trim().toLowerCase(Locale.ROOT)));
        mails.remove(email);
        authController.sendLoginCode(new LoginEmailCodeCodeRequest(email), request("203.0.113.20"));
        Matcher matcher = OTP_IN_TEXT.matcher(mails.get(email).textBody());
        assertTrue(matcher.find(), "邮件正文应包含 6 位验证码");
        ApiResponse<AuthResultVO> response = authController.loginByEmailCode(
                new LoginEmailCodeRequest(email, matcher.group(1), os, model, appVersion),
                request("203.0.113.20"));
        return response.getData();
    }

    private static MockHttpServletRequest bearer(String uri, String token)
    {
        MockHttpServletRequest http = new MockHttpServletRequest("POST", uri);
        http.addHeader("Authorization", "Bearer " + token);
        return http;
    }

    private static MockHttpServletRequest request(String forwardedFor)
    {
        MockHttpServletRequest http = new MockHttpServletRequest();
        http.addHeader("X-Forwarded-For", forwardedFor);
        http.setRemoteAddr("127.0.0.1");
        return http;
    }

    private void insertUser(String encodedPassword) throws Exception
    {
        try (PreparedStatement ps = conn.prepareStatement(
                "INSERT INTO app_user (user_no, email, password, register_source, status, del_flag, "
                        + "privacy_version, password_set_at, create_by) "
                        + "VALUES (?, ?, ?, 'EMAIL', '0', '0', ?, ?, 'APP')"))
        {
            ps.setString(1, UUID.randomUUID().toString().replace("-", ""));
            ps.setString(2, email);
            ps.setString(3, encodedPassword);
            ps.setString(4, POLICY_VERSION);
            ps.setObject(5, LocalDateTime.now());
            ps.executeUpdate();
        }
    }

    private void insertCurrentPolicy(AppPrivacyPolicyMapper policyMapper) throws Exception
    {
        try (PreparedStatement ps = conn.prepareStatement(
                "UPDATE app_privacy_policy SET is_current='0' WHERE is_current='1'"))
        {
            ps.executeUpdate();
        }
        try (PreparedStatement ps = conn.prepareStatement(
                "INSERT INTO app_privacy_policy (version, effective_time, policy_url, is_current, create_by) "
                        + "VALUES (?, CURRENT_TIMESTAMP, ?, '1', 'APP') "
                        + "ON CONFLICT (version) DO UPDATE SET effective_time=EXCLUDED.effective_time, "
                        + "policy_url=EXCLUDED.policy_url, is_current='1'"))
        {
            ps.setString(1, POLICY_VERSION);
            ps.setString(2, "https://example.com/privacy/" + POLICY_VERSION);
            ps.executeUpdate();
        }
        assertNotNull(policyMapper.selectCurrent(), "当前隐私政策应可读");
    }

    private int count(String sql, Object... params) throws Exception
    {
        try (PreparedStatement ps = conn.prepareStatement(sql))
        {
            bind(ps, params);
            try (ResultSet rs = ps.executeQuery())
            {
                rs.next();
                return rs.getInt(1);
            }
        }
    }

    private void executeUpdate(String sql, Object... params) throws Exception
    {
        try (PreparedStatement ps = conn.prepareStatement(sql))
        {
            bind(ps, params);
            ps.executeUpdate();
        }
    }

    private static void bind(PreparedStatement ps, Object... params) throws Exception
    {
        for (int i = 0; i < params.length; i++)
        {
            ps.setObject(i + 1, params[i]);
        }
    }

    private static void loadMapper(Configuration configuration, String resource)
    {
        try (InputStream in = SessionControllerTest.class.getClassLoader().getResourceAsStream(resource))
        {
            assertNotNull(in, "Mapper XML 不存在: " + resource);
            new XMLMapperBuilder(in, configuration, resource, configuration.getSqlFragments()).parse();
        }
        catch (Exception e)
        {
            throw new IllegalStateException("加载 Mapper XML 失败: " + resource, e);
        }
    }
}
