package com.tymo.app.service;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.io.InputStream;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.Savepoint;
import java.time.LocalDateTime;
import java.util.Set;
import java.util.UUID;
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
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.transaction.support.SimpleTransactionStatus;
import org.springframework.transaction.support.TransactionOperations;
import org.springframework.web.method.HandlerMethod;
import com.tymo.app.config.JwtProperties;
import com.tymo.app.controller.AuthController;
import com.tymo.app.controller.SessionController;
import com.tymo.app.domain.AuthErrorCode;
import com.tymo.app.domain.AuthException;
import com.tymo.app.domain.LoginType;
import com.tymo.app.domain.entity.AppPrivacyPolicy;
import com.tymo.app.domain.entity.AppUser;
import com.tymo.app.dto.request.ConsentRequest;
import com.tymo.app.dto.response.ApiResponse;
import com.tymo.app.dto.response.AuthTokenVO;
import com.tymo.app.dto.response.ConsentResultVO;
import com.tymo.app.mapper.AppAuthLogMapper;
import com.tymo.app.mapper.AppConsentLogMapper;
import com.tymo.app.mapper.AppPrivacyPolicyMapper;
import com.tymo.app.mapper.AppUserMapper;
import com.tymo.app.security.AuthContext;
import com.tymo.app.security.AuthInterceptor;
import com.tymo.app.security.JwtTokenProvider;
import com.tymo.app.security.TestSecurityKeys;
import com.tymo.app.support.AuditRecorder;
import com.tymo.app.support.DeviceInfo;
import com.tymo.app.support.RedisKeyFactory;

/**
 * T17 验收：隐私政策版本判定、{@code POST /consent} 同意/撤回与 needConsent 门禁（SC-7）。
 * <p>
 * 使用本地 PostgreSQL（单连接 + 事务回滚）与本地 Redis（随机键前缀）做真实链路验证；测后无残留。
 *
 * @author tymo
 */
class ConsentServiceTest
{
    private static final String POLICY_VERSION = "2026.12.1";
    private static final String DB_URL = System.getenv().getOrDefault(
            "AUTH_TEST_DB_URL", "jdbc:postgresql://localhost:5432/ry_cloud");
    private static final String DB_USER = System.getenv("AUTH_TEST_DB_USER");
    private static final String DB_PASSWORD = System.getenv("AUTH_TEST_DB_PASSWORD");

    private final String email = "t17-" + UUID.randomUUID().toString().substring(0, 12) + "@example.com";

    private LettuceConnectionFactory connectionFactory;
    private StringRedisTemplate redis;
    private Connection conn;
    private AutoCloseable dbSession;
    private SqlSession sqlSession;
    private AppUserMapper userMapper;
    private AppPrivacyPolicyMapper policyMapper;
    private PrivacyPolicyService privacyPolicyService;
    private ConsentService consentService;
    private SessionService sessionService;
    private JwtTokenProvider jwtTokenProvider;
    private AuthController authController;
    private String prefix;
    private long userId;

    @BeforeEach
    void setUp() throws Exception
    {
        AuthContext.clear();
        prefix = RedisKeyFactory.DEFAULT_PREFIX + "test:" + UUID.randomUUID() + ":";
        connectionFactory = new LettuceConnectionFactory("127.0.0.1", 6379);
        connectionFactory.afterPropertiesSet();
        redis = new StringRedisTemplate(connectionFactory);
        redis.afterPropertiesSet();
        RedisKeyFactory keys = new RedisKeyFactory(prefix);

        conn = DriverManager.getConnection(DB_URL, DB_USER, DB_PASSWORD);
        conn.setAutoCommit(false);
        Configuration configuration = new Configuration(
                new Environment("t17-test", new JdbcTransactionFactory(),
                        new UnpooledDataSource("org.postgresql.Driver", DB_URL, DB_USER, DB_PASSWORD)));
        loadMapper(configuration, "mapper/app/AppUserMapper.xml");
        loadMapper(configuration, "mapper/app/AppPrivacyPolicyMapper.xml");
        loadMapper(configuration, "mapper/app/AppAuthLogMapper.xml");
        loadMapper(configuration, "mapper/app/AppConsentLogMapper.xml");
        SqlSessionFactory factory = new SqlSessionFactoryBuilder().build(configuration);
        sqlSession = factory.openSession(conn);
        dbSession = sqlSession;

        userMapper = sqlSession.getMapper(AppUserMapper.class);
        policyMapper = sqlSession.getMapper(AppPrivacyPolicyMapper.class);
        AppAuthLogMapper authLogMapper = sqlSession.getMapper(AppAuthLogMapper.class);
        AppConsentLogMapper consentLogMapper = sqlSession.getMapper(AppConsentLogMapper.class);
        insertCurrentPolicy();

        AuditRecorder auditRecorder = new AuditRecorder(authLogMapper, consentLogMapper);
        privacyPolicyService = new PrivacyPolicyService(policyMapper, 0L);
        JwtProperties props = TestSecurityKeys.newProperties();
        jwtTokenProvider = new JwtTokenProvider(props);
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
        consentService = new ConsentService(userMapper, privacyPolicyService, auditRecorder, txOps);
        authController = new AuthController(mock(AuthService.class), consentService);
        userId = insertUser(null);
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
    void agreeUpdatesUserWritesAuditAndUnblocksGate() throws Exception
    {
        AuthTokenVO tokens = createSession();
        AuthContext.set(auth(tokens));
        AuthInterceptor interceptor = new AuthInterceptor(jwtTokenProvider, sessionService, consentService);

        // 初始 privacy_version 为空 → needConsent
        assertTrue(consentService.needConsent(userId));
        HandlerMethod meHandler = new HandlerMethod(new Object(), SessionController.class.getMethod("me"));
        AuthException blocked = assertThrows(AuthException.class, () -> interceptor.preHandle(
                bearer("GET", "/api/v1/auth/me", tokens.accessToken()), new MockHttpServletResponse(), meHandler));
        assertEquals(AuthErrorCode.AUTH_1003, blocked.getErrorCode());

        // needConsent=true 时 /consent 仍放行
        MockHttpServletRequest consentReq = bearer("POST", "/api/v1/auth/consent", tokens.accessToken());
        assertTrue(interceptor.preHandle(consentReq, new MockHttpServletResponse(), meHandler));
        interceptor.afterCompletion(consentReq, new MockHttpServletResponse(), meHandler, null);

        AuthContext.set(auth(tokens));
        ApiResponse<ConsentResultVO> response = authController.consent(
                new ConsentRequest(POLICY_VERSION, "AGREE"), request("203.0.113.30, 10.0.0.1"));
        assertEquals(ApiResponse.OK_CODE, response.getCode());
        assertEquals(POLICY_VERSION, response.getData().privacyVersion());
        assertNotNull(response.getData().privacyAgreedAt());

        assertEquals(1, count("SELECT count(*) FROM app_user WHERE user_id=? AND privacy_version=? "
                + "AND privacy_agreed_at IS NOT NULL AND update_by='APP'", userId, POLICY_VERSION));
        assertEquals(1, count("SELECT count(*) FROM app_consent_log WHERE user_id=? AND action='AGREE' "
                + "AND policy_version=? AND ipaddr='203.0.113.30'", userId, POLICY_VERSION));

        assertFalse(consentService.needConsent(userId));
        assertTrue(interceptor.preHandle(bearer("GET", "/api/v1/auth/me", tokens.accessToken()),
                new MockHttpServletResponse(), meHandler));
        interceptor.afterCompletion(bearer("GET", "/api/v1/auth/me", tokens.accessToken()),
                new MockHttpServletResponse(), meHandler, null);
    }

    @Test
    void agreeRejectsWrongVersionOrMissingCurrentPolicyWithoutWrites() throws Exception
    {
        AuthTokenVO tokens = createSession();
        AuthContext.set(auth(tokens));

        assertEquals(AuthErrorCode.AUTH_1003, assertThrows(AuthException.class, () -> authController.consent(
                new ConsentRequest("2025.01.1", "AGREE"), request("203.0.113.31"))).getErrorCode());
        assertEquals(0, count("SELECT count(*) FROM app_consent_log WHERE user_id=?", userId));
        assertEquals(1, count("SELECT count(*) FROM app_user WHERE user_id=? AND privacy_version IS NULL", userId));

        // 未配置当前政策：AGREE 仍拒绝，避免无同意依据写入
        executeUpdate("UPDATE app_privacy_policy SET is_current='0' WHERE is_current='1'");
        sqlSession.clearCache();
        privacyPolicyService.evictCache();
        assertEquals(AuthErrorCode.AUTH_1003, assertThrows(AuthException.class, () -> authController.consent(
                new ConsentRequest(POLICY_VERSION, "AGREE"), request("203.0.113.31"))).getErrorCode());
        assertEquals(0, count("SELECT count(*) FROM app_consent_log WHERE user_id=? AND action='AGREE'", userId));
        // 政策数据缺失时不把存量用户锁死（注册/同意接口仍会拒绝）
        assertFalse(consentService.needConsent(userId));
    }

    @Test
    void withdrawClearsConsentBlocksMeAndAllowsOnlyExemptEndpoints() throws Exception
    {
        AuthTokenVO tokens = createSession();
        AuthContext.set(auth(tokens));
        authController.consent(new ConsentRequest(POLICY_VERSION, "AGREE"), request("203.0.113.32"));
        assertFalse(consentService.needConsent(userId));

        ApiResponse<ConsentResultVO> withdrawn = authController.consent(
                new ConsentRequest(POLICY_VERSION, "WITHDRAW"), request("203.0.113.33"));
        assertEquals(ApiResponse.OK_CODE, withdrawn.getCode());
        assertNull(withdrawn.getData().privacyVersion());
        assertNull(withdrawn.getData().privacyAgreedAt());

        assertEquals(1, count("SELECT count(*) FROM app_user WHERE user_id=? AND privacy_version IS NULL "
                + "AND privacy_agreed_at IS NULL AND update_by='APP'", userId));
        assertEquals(1, count("SELECT count(*) FROM app_consent_log WHERE user_id=? AND action='WITHDRAW' "
                + "AND policy_version=? AND ipaddr='203.0.113.33'", userId, POLICY_VERSION));
        assertTrue(consentService.needConsent(userId));

        AuthInterceptor interceptor = new AuthInterceptor(jwtTokenProvider, sessionService, consentService);
        HandlerMethod meHandler = new HandlerMethod(new Object(), SessionController.class.getMethod("me"));
        assertEquals(AuthErrorCode.AUTH_1003, assertThrows(AuthException.class, () -> interceptor.preHandle(
                bearer("GET", "/api/v1/auth/me", tokens.accessToken()), new MockHttpServletResponse(),
                meHandler)).getErrorCode());

        // /consent、/logout、/account/delete 在 needConsent=true 时仍放行
        for (String path : new String[] {"/api/v1/auth/consent", "/api/v1/auth/logout",
                "/api/v1/auth/account/delete"})
        {
            MockHttpServletRequest req = bearer("POST", path, tokens.accessToken());
            assertTrue(interceptor.preHandle(req, new MockHttpServletResponse(), meHandler), path);
            interceptor.afterCompletion(req, new MockHttpServletResponse(), meHandler, null);
        }

        // 撤回后可重新同意最新政策，门禁恢复
        AuthContext.set(auth(tokens));
        ApiResponse<ConsentResultVO> reAgreed = authController.consent(
                new ConsentRequest(POLICY_VERSION, "AGREE"), request("203.0.113.34"));
        assertEquals(POLICY_VERSION, reAgreed.getData().privacyVersion());
        assertFalse(consentService.needConsent(userId));
        // 重新同意写第二条 AGREE 审计（首次同意一条 + 撤回后重新同意一条）
        assertEquals(2, count("SELECT count(*) FROM app_consent_log WHERE user_id=? AND action='AGREE'", userId));
    }

    @Test
    void withdrawAllowedWithoutCurrentPolicyAndFallsBackToRecordedVersion() throws Exception
    {
        executeUpdate("UPDATE app_user SET privacy_version='2025.01.1', privacy_agreed_at=CURRENT_TIMESTAMP "
                + "WHERE user_id=?", userId);
        executeUpdate("UPDATE app_privacy_policy SET is_current='0' WHERE is_current='1'");
        sqlSession.clearCache();
        privacyPolicyService.evictCache();

        AuthTokenVO tokens = createSession();
        AuthContext.set(auth(tokens));
        // 撤回不依赖当前政策是否配置，且空白版本回落到用户最近同意版本
        ApiResponse<ConsentResultVO> withdrawn = authController.consent(
                new ConsentRequest("  ", "WITHDRAW"), request("203.0.113.35"));
        assertEquals(ApiResponse.OK_CODE, withdrawn.getCode());
        assertNull(withdrawn.getData().privacyVersion());
        assertEquals(1, count("SELECT count(*) FROM app_consent_log WHERE user_id=? AND action='WITHDRAW' "
                + "AND policy_version='2025.01.1'", userId));
        assertEquals(1, count("SELECT count(*) FROM app_user WHERE user_id=? AND privacy_version IS NULL "
                + "AND privacy_agreed_at IS NULL", userId));
    }

    @Test
    void consentRequiresAuthenticationActiveUserAndValidAction() throws Exception
    {
        // 未鉴权
        AuthContext.clear();
        assertEquals(AuthErrorCode.AUTH_1016, assertThrows(AuthException.class, () -> authController.consent(
                new ConsentRequest(POLICY_VERSION, "AGREE"), request("203.0.113.36"))).getErrorCode());

        // 不存在的用户 / 停用用户
        AuthContext.set(new AuthContext.AuthenticatedUser(999999999L, "no-such-user",
                UUID.randomUUID().toString(), UUID.randomUUID().toString(), 1L));
        assertEquals(AuthErrorCode.AUTH_1002, assertThrows(AuthException.class, () -> authController.consent(
                new ConsentRequest(POLICY_VERSION, "AGREE"), request("203.0.113.36"))).getErrorCode());

        executeUpdate("UPDATE app_user SET status='1' WHERE user_id=?", userId);
        sqlSession.clearCache();
        AuthTokenVO tokens = createSession();
        AuthContext.set(auth(tokens));
        assertEquals(AuthErrorCode.AUTH_1002, assertThrows(AuthException.class, () -> authController.consent(
                new ConsentRequest(POLICY_VERSION, "AGREE"), request("203.0.113.36"))).getErrorCode());
        assertEquals(AuthErrorCode.AUTH_1002, assertThrows(AuthException.class, () -> authController.consent(
                new ConsentRequest(POLICY_VERSION, "WITHDRAW"), request("203.0.113.36"))).getErrorCode());

        // 非法动作与非 ConsentRequest（直接调服务）参数
        executeUpdate("UPDATE app_user SET status='0' WHERE user_id=?", userId);
        sqlSession.clearCache();
        assertEquals(IllegalArgumentException.class, assertThrows(IllegalArgumentException.class,
                () -> consentService.consent(auth(tokens), new ConsentRequest(POLICY_VERSION, "DROP"),
                        DeviceInfo.empty())).getClass());
        assertEquals(IllegalArgumentException.class, assertThrows(IllegalArgumentException.class,
                () -> consentService.consent(auth(tokens), null, DeviceInfo.empty())).getClass());
        assertEquals(AuthErrorCode.AUTH_1016, assertThrows(AuthException.class,
                () -> consentService.consent(null, new ConsentRequest(POLICY_VERSION, "AGREE"),
                        DeviceInfo.empty())).getErrorCode());
    }

    @Test
    void repeatedAgreeKeepsAuditTrailAndWithdrawIsIdempotent() throws Exception
    {
        AuthTokenVO tokens = createSession();
        AuthContext.set(auth(tokens));
        authController.consent(new ConsentRequest(POLICY_VERSION, "AGREE"), request("203.0.113.37"));
        authController.consent(new ConsentRequest(POLICY_VERSION, "AGREE"), request("203.0.113.37"));
        assertEquals(2, count("SELECT count(*) FROM app_consent_log WHERE user_id=? AND action='AGREE'", userId));

        authController.consent(new ConsentRequest(POLICY_VERSION, "WITHDRAW"), request("203.0.113.38"));
        authController.consent(new ConsentRequest(POLICY_VERSION, "WITHDRAW"), request("203.0.113.38"));
        assertEquals(2, count("SELECT count(*) FROM app_consent_log WHERE user_id=? AND action='WITHDRAW'", userId));
        assertEquals(1, count("SELECT count(*) FROM app_user WHERE user_id=? AND privacy_version IS NULL "
                + "AND privacy_agreed_at IS NULL", userId));
        assertEquals(1, count("SELECT count(*) FROM app_user WHERE user_id=? AND update_by='APP'", userId));
    }

    @Test
    void policyCacheCachesCurrentWithinTtlAndNeverCachesMissingPolicy()
    {
        AppPrivacyPolicy policy = policy(POLICY_VERSION);
        AppPrivacyPolicy newer = policy("2026.12.2");
        AppPrivacyPolicyMapper mapper = mock(AppPrivacyPolicyMapper.class);
        when(mapper.selectCurrent()).thenReturn(policy, newer);

        PrivacyPolicyService cached = new PrivacyPolicyService(mapper, 60_000L);
        assertEquals(POLICY_VERSION, cached.getCurrent().getVersion());
        assertEquals(POLICY_VERSION, cached.getCurrent().getVersion(), "TTL 内命中进程缓存");
        verify(mapper, times(1)).selectCurrent();

        cached.evictCache();
        assertEquals("2026.12.2", cached.getCurrent().getVersion());
        verify(mapper, times(2)).selectCurrent();

        // 未配置当前政策不缓存，配置补齐后立即生效
        AppPrivacyPolicyMapper missingMapper = mock(AppPrivacyPolicyMapper.class);
        when(missingMapper.selectCurrent()).thenReturn(null, policy);
        PrivacyPolicyService uncachedMissing = new PrivacyPolicyService(missingMapper, 60_000L);
        assertNull(uncachedMissing.getCurrent());
        assertEquals(POLICY_VERSION, uncachedMissing.getCurrent().getVersion());
        verify(missingMapper, times(2)).selectCurrent();

        // TTL=0 时禁用缓存
        AppPrivacyPolicyMapper noCacheMapper = mock(AppPrivacyPolicyMapper.class);
        when(noCacheMapper.selectCurrent()).thenReturn(policy, newer);
        PrivacyPolicyService noCache = new PrivacyPolicyService(noCacheMapper, 0L);
        assertEquals(POLICY_VERSION, noCache.getCurrent().getVersion());
        assertEquals("2026.12.2", noCache.getCurrent().getVersion());
        verify(noCacheMapper, times(2)).selectCurrent();
    }

    @Test
    void needConsentFalseForUnknownUserAndComparesAgainstCurrentPolicy() throws Exception
    {
        assertFalse(consentService.needConsent(999999999L));

        executeUpdate("UPDATE app_user SET privacy_version=? WHERE user_id=?", POLICY_VERSION, userId);
        sqlSession.clearCache();
        assertFalse(consentService.needConsent(userId));

        executeUpdate("UPDATE app_user SET privacy_version='2025.01.1' WHERE user_id=?", userId);
        sqlSession.clearCache();
        assertTrue(consentService.needConsent(userId));

        executeUpdate("UPDATE app_user SET privacy_version=NULL WHERE user_id=?", userId);
        sqlSession.clearCache();
        assertTrue(consentService.needConsent(userId));
    }

    private static AppPrivacyPolicy policy(String version)
    {
        AppPrivacyPolicy policy = new AppPrivacyPolicy();
        policy.setVersion(version);
        policy.setIsCurrent("1");
        policy.setPolicyUrl("https://example.com/privacy/" + version);
        policy.setEffectiveTime(LocalDateTime.now());
        return policy;
    }

    private AuthTokenVO createSession()
    {
        AppUser user = userMapper.selectByUserId(userId);
        assertNotNull(user);
        return sessionService.createSession(user, LoginType.EMAIL,
                new DeviceInfo("IOS", "iPhone16", "1.2.0", "203.0.113.10"));
    }

    private AuthContext.AuthenticatedUser auth(AuthTokenVO tokens)
    {
        JwtTokenProvider.AccessTokenClaims claims = jwtTokenProvider.parse(tokens.accessToken());
        return new AuthContext.AuthenticatedUser(claims.userId(), claims.userNo(), claims.sid(),
                claims.jti(), claims.ver());
    }

    private static MockHttpServletRequest bearer(String method, String uri, String token)
    {
        MockHttpServletRequest http = new MockHttpServletRequest(method, uri);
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

    private long insertUser(String privacyVersion) throws Exception
    {
        try (PreparedStatement ps = conn.prepareStatement(
                "INSERT INTO app_user (user_no, email, register_source, status, del_flag, privacy_version, "
                        + "create_by) VALUES (?, ?, 'EMAIL', '0', '0', ?, 'APP')",
                PreparedStatement.RETURN_GENERATED_KEYS))
        {
            ps.setString(1, UUID.randomUUID().toString().replace("-", ""));
            ps.setString(2, email);
            ps.setString(3, privacyVersion);
            ps.executeUpdate();
            try (ResultSet rs = ps.getGeneratedKeys())
            {
                assertTrue(rs.next());
                return rs.getLong(1);
            }
        }
    }

    private void insertCurrentPolicy() throws Exception
    {
        executeUpdate("UPDATE app_privacy_policy SET is_current='0' WHERE is_current='1'");
        executeUpdate("INSERT INTO app_privacy_policy (version, effective_time, policy_url, is_current, create_by) "
                + "VALUES (?, CURRENT_TIMESTAMP, ?, '1', 'APP') "
                + "ON CONFLICT (version) DO UPDATE SET effective_time=EXCLUDED.effective_time, "
                + "policy_url=EXCLUDED.policy_url, is_current='1'", POLICY_VERSION,
                "https://example.com/privacy/" + POLICY_VERSION);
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
        try (InputStream in = ConsentServiceTest.class.getClassLoader().getResourceAsStream(resource))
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
