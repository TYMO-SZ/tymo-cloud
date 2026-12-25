package com.tymo.app.service;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

import java.io.InputStream;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.Savepoint;
import java.sql.Timestamp;
import java.time.Duration;
import java.time.Instant;
import java.time.LocalDateTime;
import java.util.Set;
import java.util.UUID;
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
import com.tymo.app.controller.AccountController;
import com.tymo.app.domain.AuthErrorCode;
import com.tymo.app.domain.AuthException;
import com.tymo.app.domain.LoginType;
import com.tymo.app.domain.entity.AppPrivacyPolicy;
import com.tymo.app.domain.entity.AppUser;
import com.tymo.app.domain.entity.AppUserOauth;
import com.tymo.app.dto.request.AccountDeleteRequest;
import com.tymo.app.dto.response.ApiResponse;
import com.tymo.app.dto.response.AuthTokenVO;
import com.tymo.app.mapper.AppAuthLogMapper;
import com.tymo.app.mapper.AppConsentLogMapper;
import com.tymo.app.mapper.AppPrivacyPolicyMapper;
import com.tymo.app.mapper.AppUserMapper;
import com.tymo.app.mapper.AppUserOauthMapper;
import com.tymo.app.security.AuthContext;
import com.tymo.app.security.CryptoService;
import com.tymo.app.security.JwtTokenProvider;
import com.tymo.app.security.RateLimiter;
import com.tymo.app.security.TestSecurityKeys;
import com.tymo.app.support.AppleTokenClient;
import com.tymo.app.support.AuditRecorder;
import com.tymo.app.support.DeviceInfo;
import com.tymo.app.support.RedisKeyFactory;

/**
 * T18 验收：账号注销与身份释放（SC-4、SC-8）。
 * <p>
 * 使用本地 PostgreSQL（单连接 + 事务回滚）与本地 Redis（随机键前缀）真实链路验证；
 * Apple revoke 使用 Mockito 替身注入，断言传入的是解密后的明文 refresh_token 且 revoke 失败不阻断注销。
 *
 * @author tymo
 */
class AccountServiceTest
{
    private static final String POLICY_VERSION = "2026.12.1";
    private static final String PASSWORD = "Tymo#Pass2026";
    private static final String DB_URL = System.getenv().getOrDefault(
            "AUTH_TEST_DB_URL", "jdbc:postgresql://localhost:5432/ry_cloud");
    private static final String DB_USER = System.getenv("AUTH_TEST_DB_USER");
    private static final String DB_PASSWORD = System.getenv("AUTH_TEST_DB_PASSWORD");

    private final String email = "t18-" + UUID.randomUUID().toString().substring(0, 12) + "@example.com";

    private LettuceConnectionFactory connectionFactory;
    private StringRedisTemplate redis;
    private RedisKeyFactory keys;
    private Connection conn;
    private AutoCloseable dbSession;
    private SqlSession sqlSession;
    private AppUserMapper userMapper;
    private AppUserOauthMapper oauthMapper;
    private CryptoService cryptoService;
    private PrivacyPolicyService privacyPolicyService;
    private RateLimiter rateLimiter;
    private SessionService sessionService;
    private AppleTokenClient appleTokenClient;
    private AccountService accountService;
    private AccountController accountController;
    private JwtTokenProvider jwtTokenProvider;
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
                new Environment("t18-test", new JdbcTransactionFactory(),
                        new UnpooledDataSource("org.postgresql.Driver", DB_URL, DB_USER, DB_PASSWORD)));
        loadMapper(configuration, "mapper/app/AppUserMapper.xml");
        loadMapper(configuration, "mapper/app/AppUserOauthMapper.xml");
        loadMapper(configuration, "mapper/app/AppPrivacyPolicyMapper.xml");
        loadMapper(configuration, "mapper/app/AppAuthLogMapper.xml");
        loadMapper(configuration, "mapper/app/AppConsentLogMapper.xml");
        SqlSessionFactory factory = new SqlSessionFactoryBuilder().build(configuration);
        sqlSession = factory.openSession(conn);
        dbSession = sqlSession;

        userMapper = sqlSession.getMapper(AppUserMapper.class);
        oauthMapper = sqlSession.getMapper(AppUserOauthMapper.class);
        AppPrivacyPolicyMapper policyMapper = sqlSession.getMapper(AppPrivacyPolicyMapper.class);
        AppAuthLogMapper authLogMapper = sqlSession.getMapper(AppAuthLogMapper.class);
        AppConsentLogMapper consentLogMapper = sqlSession.getMapper(AppConsentLogMapper.class);
        insertCurrentPolicy(policyMapper);

        JwtProperties props = TestSecurityKeys.newProperties();
        cryptoService = new CryptoService(props);
        jwtTokenProvider = new JwtTokenProvider(props);
        sessionService = new SessionService(redis, jwtTokenProvider, keys);
        rateLimiter = new RateLimiter(redis, keys);
        privacyPolicyService = new PrivacyPolicyService(policyMapper, 0L);
        appleTokenClient = mock(AppleTokenClient.class);
        AuditRecorder auditRecorder = new AuditRecorder(authLogMapper, consentLogMapper);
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
        accountService = new AccountService(userMapper, oauthMapper, cryptoService, sessionService,
                rateLimiter, appleTokenClient, privacyPolicyService, auditRecorder, txOps);
        accountController = new AccountController(accountService);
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
    void deleteWithPasswordSoftDeletesReleasesEmailUnbindsAndInvalidatesAllDevices() throws Exception
    {
        AppUser user = insertUser(email, PASSWORD, "EMAIL", POLICY_VERSION);
        long uid = user.getUserId();
        insertOauth(uid, "GOOGLE", "google-sub-" + UUID.randomUUID(), email, null);
        String rawAppleToken = "raw-apple-token-" + UUID.randomUUID();
        insertOauth(uid, "APPLE", "apple-sub-" + UUID.randomUUID(),
                "relay+" + UUID.randomUUID() + "@privaterelay.appleid.com", rawAppleToken);
        when(appleTokenClient.revokeWithRetry(rawAppleToken)).thenReturn(true);

        AuthTokenVO deviceA = createSession(user, LoginType.EMAIL, "IOS", "iPhone16");
        AuthTokenVO deviceB = createSession(user, LoginType.EMAIL, "ANDROID", "Pixel9");
        long versionBefore = sessionService.getTokenVersion(uid);
        // 两设备令牌初始均有效
        sessionService.assertSessionValid(jwtTokenProvider.parse(deviceA.accessToken()));
        sessionService.assertSessionValid(jwtTokenProvider.parse(deviceB.accessToken()));

        setAuth(deviceA);
        ApiResponse<Void> response = accountController.delete(new AccountDeleteRequest(PASSWORD),
                request("203.0.113.30"));
        assertEquals(ApiResponse.OK_CODE, response.getCode());
        assertNotNull(response.getTraceId());

        // Apple revoke 使用解密后的明文 refresh_token
        verify(appleTokenClient, times(1)).revokeWithRetry(rawAppleToken);

        // app_user：软删 + 邮箱释放为 deleted+{user_no}@{domain}，user_no 不变
        assertEquals(1, count("SELECT count(*) FROM app_user WHERE user_id=? AND del_flag='2' "
                + "AND deleted_at IS NOT NULL AND email=? AND user_no=?",
                uid, "deleted+" + user.getUserNo() + "@example.com", user.getUserNo()));
        // OAuth 绑定全部解绑
        assertEquals(0, count("SELECT count(*) FROM app_user_oauth WHERE user_id=?", uid));
        // 审计：DELETE 成功 + 同意撤回留痕
        assertEquals(1, count("SELECT count(*) FROM app_auth_log WHERE login_type='DELETE' AND status='0' "
                + "AND user_id=? AND identifier=? AND ipaddr='203.0.113.30' AND fail_reason IS NULL",
                uid, email));
        assertEquals(1, count("SELECT count(*) FROM app_consent_log WHERE user_id=? AND action='WITHDRAW' "
                + "AND policy_version=? AND ipaddr='203.0.113.30'", uid, POLICY_VERSION));

        // 全端令牌失效：会话删除且令牌版本递增
        assertTrue(sessionService.getTokenVersion(uid) > versionBefore);
        assertEquals(AuthErrorCode.AUTH_1016, assertThrows(AuthException.class,
                () -> sessionService.assertSessionValid(jwtTokenProvider.parse(deviceA.accessToken())))
                .getErrorCode());
        assertEquals(AuthErrorCode.AUTH_1016, assertThrows(AuthException.class,
                () -> sessionService.assertSessionValid(jwtTokenProvider.parse(deviceB.accessToken())))
                .getErrorCode());

        // 原邮箱不再绑定旧账号，且可重新注册（唯一约束已释放）
        sqlSession.clearCache();
        assertNull(userMapper.selectByEmail(email));
        AppUser reRegistered = insertUser(email, PASSWORD, "EMAIL", POLICY_VERSION);
        assertNotNull(reRegistered.getUserId());
        assertNotEquals(uid, reRegistered.getUserId().longValue());
        assertNotEquals(user.getUserNo(), reRegistered.getUserNo());
        sqlSession.clearCache();
        AppUser found = userMapper.selectByEmail(email);
        assertNotNull(found);
        assertEquals(reRegistered.getUserId(), found.getUserId());
    }

    @Test
    void wrongPasswordFailsKeepsAccountAndLocksAfterFiveFailures() throws Exception
    {
        AppUser user = insertUser(email, PASSWORD, "EMAIL", POLICY_VERSION);
        long uid = user.getUserId();
        insertOauth(uid, "GOOGLE", "google-sub-" + UUID.randomUUID(), email, null);
        AuthTokenVO tokens = createSession(user, LoginType.EMAIL, "IOS", "iPhone16");
        // 会话非近 5 分钟内新建（无法作为重新验证）→ 需重新认证
        redis.opsForHash().put(keys.session(tokens.sid()), "createdAt",
                Instant.now().minus(Duration.ofMinutes(10)).toString());
        setAuth(tokens);

        // 未提交密码且会话不在 5 分钟重新验证窗口内 → AUTH-1016
        assertEquals(AuthErrorCode.AUTH_1016, assertThrows(AuthException.class,
                () -> accountController.delete(new AccountDeleteRequest(null), request("203.0.113.31")))
                .getErrorCode());

        // 前 4 次密码错误返回 AUTH-1001，第 5 次触发锁定 AUTH-1010
        for (int i = 1; i <= 4; i++)
        {
            assertEquals(AuthErrorCode.AUTH_1001, assertThrows(AuthException.class,
                    () -> accountController.delete(new AccountDeleteRequest("WrongPass#" + UUID.randomUUID()),
                            request("203.0.113.31"))).getErrorCode());
        }
        assertEquals(AuthErrorCode.AUTH_1010, assertThrows(AuthException.class,
                () -> accountController.delete(new AccountDeleteRequest("AnotherWrong#123"),
                        request("203.0.113.31"))).getErrorCode());
        // 锁定期间即使密码正确也拒绝
        assertEquals(AuthErrorCode.AUTH_1010, assertThrows(AuthException.class,
                () -> accountController.delete(new AccountDeleteRequest(PASSWORD), request("203.0.113.31")))
                .getErrorCode());

        // 账号、绑定与会话均保持原样
        assertEquals(1, count("SELECT count(*) FROM app_user WHERE user_id=? AND del_flag='0' AND email=?",
                uid, email));
        assertEquals(1, count("SELECT count(*) FROM app_user_oauth WHERE user_id=?", uid));
        sessionService.assertSessionValid(jwtTokenProvider.parse(tokens.accessToken()));
        // 失败审计已落库（不记录密码明文）
        assertTrue(count("SELECT count(*) FROM app_auth_log WHERE login_type='DELETE' AND status='1' "
                + "AND user_id=? AND fail_reason='AUTH-1001'", uid) >= 4);
        assertTrue(count("SELECT count(*) FROM app_auth_log WHERE login_type='DELETE' AND status='1' "
                + "AND user_id=? AND fail_reason='AUTH-1010'", uid) >= 1);
        assertEquals(0, count("SELECT count(*) FROM app_auth_log WHERE login_type='DELETE' AND status='1' "
                + "AND fail_reason LIKE '%WrongPass%'"));
    }

    @Test
    void oauthOnlyUserDeletesWithFreshOAuthReauthAndRejectsStaleOrPassword() throws Exception
    {
        AppUser user = insertUser(email, null, "GOOGLE", POLICY_VERSION);
        long uid = user.getUserId();
        insertOauth(uid, "GOOGLE", "google-sub-" + UUID.randomUUID(), email, null);

        // 旧 OAuth 会话（10 分钟前创建）不能作为注销校验
        AuthTokenVO stale = createSession(user, LoginType.GOOGLE, "ANDROID", "Pixel9");
        redis.opsForHash().put(keys.session(stale.sid()), "createdAt",
                Instant.now().minus(Duration.ofMinutes(10)).toString());
        setAuth(stale);
        assertEquals(AuthErrorCode.AUTH_1016, assertThrows(AuthException.class,
                () -> accountController.delete(new AccountDeleteRequest(null), request("203.0.113.32")))
                .getErrorCode());
        // OAuth-only 账号提交密码 → AUTH-1011
        assertEquals(AuthErrorCode.AUTH_1011, assertThrows(AuthException.class,
                () -> accountController.delete(new AccountDeleteRequest("AnyPass#12345"),
                        request("203.0.113.32"))).getErrorCode());
        assertEquals(1, count("SELECT count(*) FROM app_user WHERE user_id=? AND del_flag='0'", uid));

        // 重新走一次 OAuth 登录得到新会话（近 5 分钟内）后可注销
        AuthTokenVO fresh = createSession(user, LoginType.GOOGLE, "ANDROID", "Pixel9");
        setAuth(fresh);
        ApiResponse<Void> response = accountController.delete(null, request("203.0.113.33"));
        assertEquals(ApiResponse.OK_CODE, response.getCode());
        assertEquals(1, count("SELECT count(*) FROM app_user WHERE user_id=? AND del_flag='2' "
                + "AND email=? AND deleted_at IS NOT NULL", uid,
                "deleted+" + user.getUserNo() + "@example.com"));
        assertEquals(0, count("SELECT count(*) FROM app_user_oauth WHERE user_id=?", uid));
        assertEquals(1, count("SELECT count(*) FROM app_auth_log WHERE login_type='DELETE' AND status='0' "
                + "AND user_id=? AND ipaddr='203.0.113.33'", uid));
        assertEquals(AuthErrorCode.AUTH_1016, assertThrows(AuthException.class,
                () -> sessionService.assertSessionValid(jwtTokenProvider.parse(fresh.accessToken())))
                .getErrorCode());
        // Google 绑定无 Apple token，不应调用 revoke
        verifyNoInteractions(appleTokenClient);
    }

    @Test
    void appleRevokeFailureDoesNotBlockDeletionAndCorruptedTokenSkipsRevoke() throws Exception
    {
        AppUser user = insertUser(email, PASSWORD, "EMAIL", POLICY_VERSION);
        long uid = user.getUserId();
        String rawAppleToken = "raw-apple-refresh-" + UUID.randomUUID();
        insertOauth(uid, "APPLE", "apple-sub-" + UUID.randomUUID(),
                "apple+" + UUID.randomUUID() + "@example.com", rawAppleToken);
        when(appleTokenClient.revokeWithRetry(rawAppleToken)).thenReturn(false);
        AuthTokenVO tokens = createSession(user, LoginType.EMAIL, "IOS", "iPhone16");
        setAuth(tokens);

        ApiResponse<Void> response = accountController.delete(new AccountDeleteRequest(PASSWORD),
                request("203.0.113.34"));
        assertEquals(ApiResponse.OK_CODE, response.getCode());
        verify(appleTokenClient).revokeWithRetry(rawAppleToken);
        assertEquals(1, count("SELECT count(*) FROM app_user WHERE user_id=? AND del_flag='2'", uid));
        assertEquals(0, count("SELECT count(*) FROM app_user_oauth WHERE user_id=?", uid));

        // 损坏的密文无法解密时不调用 revoke，但仍允许注销
        String email2 = "t18-bad-" + UUID.randomUUID().toString().substring(0, 10) + "@example.com";
        AppUser user2 = insertUser(email2, PASSWORD, "EMAIL", POLICY_VERSION);
        long uid2 = user2.getUserId();
        insertOauthWithEncryptedToken(uid2, "APPLE", "apple-sub-" + UUID.randomUUID(),
                "apple2@example.com", "not-valid-base64-ciphertext");
        AuthTokenVO tokens2 = createSession(user2, LoginType.EMAIL, "IOS", "iPhone16");
        setAuth(tokens2);
        assertEquals(ApiResponse.OK_CODE, accountController.delete(new AccountDeleteRequest(PASSWORD),
                request("203.0.113.35")).getCode());
        assertEquals(1, count("SELECT count(*) FROM app_user WHERE user_id=? AND del_flag='2'", uid2));
        assertEquals(0, count("SELECT count(*) FROM app_user_oauth WHERE user_id=?", uid2));
        // 仅第一次调用；第二个账号的损坏密文被跳过
        verify(appleTokenClient, times(1)).revokeWithRetry(anyString());
    }

    @Test
    void appleRelayUserWithoutEmailDeletesKeepingNullEmail() throws Exception
    {
        AppUser user = insertUser(null, null, "APPLE", POLICY_VERSION);
        long uid = user.getUserId();
        String sub = "apple-sub-" + UUID.randomUUID();
        insertOauth(uid, "APPLE", sub, "relay-" + UUID.randomUUID() + "@privaterelay.appleid.com", null);
        AuthTokenVO tokens = createSession(user, LoginType.APPLE, "IOS", "iPhone16");
        setAuth(tokens);

        assertEquals(ApiResponse.OK_CODE, accountController.delete(null, request("203.0.113.36")).getCode());
        assertEquals(1, count("SELECT count(*) FROM app_user WHERE user_id=? AND del_flag='2' "
                + "AND email IS NULL AND deleted_at IS NOT NULL", uid));
        assertEquals(0, count("SELECT count(*) FROM app_user_oauth WHERE user_id=?", uid));
        assertEquals(1, count("SELECT count(*) FROM app_consent_log WHERE user_id=? AND action='WITHDRAW' "
                + "AND policy_version=?", uid, POLICY_VERSION));

        // 绑定已释放：同一 Apple sub 可重新绑定到新账号
        String newEmail = "t18-rebind-" + UUID.randomUUID().toString().substring(0, 10) + "@example.com";
        AppUser newUser = insertUser(newEmail, null, "APPLE", POLICY_VERSION);
        AppUserOauth rebind = insertOauth(newUser.getUserId(), "APPLE", sub,
                "relay-" + UUID.randomUUID() + "@privaterelay.appleid.com", null);
        assertNotNull(rebind.getId());
        verify(appleTokenClient, never()).revokeWithRetry(anyString());
    }

    @Test
    void deleteRejectsMissingAuthDisabledOrDeletedAccounts() throws Exception
    {
        // 未鉴权
        assertEquals(AuthErrorCode.AUTH_1016, assertThrows(AuthException.class,
                () -> accountController.delete(new AccountDeleteRequest(PASSWORD), request("203.0.113.37")))
                .getErrorCode());

        // 用户不存在
        JwtTokenProvider.AccessTokenClaims fake = jwtTokenProvider
                .parse(createSession(insertUser("t18-ghost-" + UUID.randomUUID().toString().substring(0, 8)
                        + "@example.com", PASSWORD, "EMAIL", POLICY_VERSION), LoginType.EMAIL, "IOS", "iPhone16")
                        .accessToken());
        AuthContext.set(new AuthContext.AuthenticatedUser(999999999L, fake.userNo(),
                fake.sid(), fake.jti(), fake.ver()));
        assertEquals(AuthErrorCode.AUTH_1002, assertThrows(AuthException.class,
                () -> accountController.delete(new AccountDeleteRequest(PASSWORD), request("203.0.113.37")))
                .getErrorCode());

        // 已停用账号
        String disabledEmail = "t18-off-" + UUID.randomUUID().toString().substring(0, 10) + "@example.com";
        AppUser disabled = insertUser(disabledEmail, PASSWORD, "EMAIL", POLICY_VERSION);
        executeUpdate("UPDATE app_user SET status='1' WHERE user_id=?", disabled.getUserId());
        sqlSession.clearCache();
        setAuth(createSession(disabled, LoginType.EMAIL, "IOS", "iPhone16"));
        assertEquals(AuthErrorCode.AUTH_1002, assertThrows(AuthException.class,
                () -> accountController.delete(new AccountDeleteRequest(PASSWORD), request("203.0.113.37")))
                .getErrorCode());
        assertEquals(1, count("SELECT count(*) FROM app_user WHERE user_id=? AND del_flag='0' "
                + "AND email=?", disabled.getUserId(), disabledEmail));

        // 已注销账号再次请求同样 AUTH-1002
        executeUpdate("UPDATE app_user SET del_flag='2', deleted_at=? WHERE user_id=?",
                LocalDateTime.now(), disabled.getUserId());
        // 恢复 status='0' 以验证 del_flag 校验生效
        executeUpdate("UPDATE app_user SET status='0' WHERE user_id=?", disabled.getUserId());
        sqlSession.clearCache();
        assertEquals(AuthErrorCode.AUTH_1002, assertThrows(AuthException.class,
                () -> accountController.delete(new AccountDeleteRequest(PASSWORD), request("203.0.113.37")))
                .getErrorCode());
    }

    @Test
    void tombstoneEmailKeepsValidLengthAndUsesFallbackDomain()
    {
        assertNull(AccountService.tombstoneEmail(null, "abc", 1L));
        assertNull(AccountService.tombstoneEmail("   ", "abc", 1L));
        assertEquals("deleted+no1@example.com",
                AccountService.tombstoneEmail("User@Example.COM", "no1", 1L));
        assertEquals("deleted+no1@deleted.invalid",
                AccountService.tombstoneEmail("malformed-email", "no1", 1L));

        String longDomain = "a@" + "d".repeat(200) + ".com";
        String tombstone = AccountService.tombstoneEmail(longDomain, "0123456789abcdef0123456789abcdef", 1L);
        assertNotNull(tombstone);
        assertTrue(tombstone.startsWith("deleted+0123456789abcdef0123456789abcdef@"));
        assertTrue(tombstone.length() <= 191, "tombstone length must fit app_user.email(191)");
        assertFalse(tombstone.contains("a@"));
    }

    private AppUser insertUser(String targetEmail, String rawPassword, String registerSource,
            String privacyVersion) throws Exception
    {
        AppUser user = new AppUser();
        user.setUserNo(UUID.randomUUID().toString().replace("-", ""));
        user.setEmail(targetEmail);
        user.setPassword(rawPassword == null ? null : cryptoService.hashPassword(rawPassword));
        user.setRegisterSource(registerSource);
        user.setStatus("0");
        user.setDelFlag("0");
        user.setLocale("en-US");
        user.setPrivacyVersion(privacyVersion);
        if (privacyVersion != null)
        {
            user.setPrivacyAgreedAt(LocalDateTime.now());
        }
        if (rawPassword != null)
        {
            user.setPasswordSetAt(LocalDateTime.now());
        }
        user.setCreateBy("APP");
        userMapper.insert(user);
        assertNotNull(user.getUserId());
        return user;
    }

    private AppUserOauth insertOauth(long userId, String provider, String sub, String providerEmail,
            String rawAppleToken) throws Exception
    {
        return insertOauthWithEncryptedToken(userId, provider, sub, providerEmail,
                rawAppleToken == null ? null : cryptoService.encrypt(rawAppleToken));
    }

    private AppUserOauth insertOauthWithEncryptedToken(long userId, String provider, String sub,
            String providerEmail, String encryptedAppleToken) throws Exception
    {
        AppUserOauth binding = new AppUserOauth();
        binding.setUserId(userId);
        binding.setProvider(provider);
        binding.setProviderUserId(sub);
        binding.setProviderEmail(providerEmail);
        binding.setAppleRefreshToken(encryptedAppleToken);
        binding.setBindTime(LocalDateTime.now());
        binding.setCreateBy("APP");
        oauthMapper.insert(binding);
        assertNotNull(binding.getId());
        return binding;
    }

    @Test
    void passwordlessEmailUserDeletesWithFreshEmailCodeSessionAndRejectsStale() throws Exception
    {
        // 验证码自动注册的无密码账号：近 5 分钟内验证码登录会话可直接注销（无需密码）
        AppUser user = insertUser(email, null, "EMAIL", POLICY_VERSION);
        long uid = user.getUserId();
        AuthTokenVO fresh = createSession(user, LoginType.EMAIL, "IOS", "iPhone16");
        setAuth(fresh);
        assertEquals(ApiResponse.OK_CODE,
                accountController.delete(new AccountDeleteRequest(null), request("203.0.113.38")).getCode());
        assertEquals(1, count("SELECT count(*) FROM app_user WHERE user_id=? AND del_flag='2' "
                + "AND email=? AND deleted_at IS NOT NULL", uid,
                "deleted+" + user.getUserNo() + "@example.com"));
        assertEquals(1, count("SELECT count(*) FROM app_auth_log WHERE login_type='DELETE' AND status='0' "
                + "AND user_id=? AND ipaddr='203.0.113.38'", uid));
        assertEquals(AuthErrorCode.AUTH_1016, assertThrows(AuthException.class,
                () -> sessionService.assertSessionValid(jwtTokenProvider.parse(fresh.accessToken())))
                .getErrorCode());

        // 超过 5 分钟的验证码登录会话不能作为重新验证依据
        String staleEmail = "t18-stale-" + UUID.randomUUID().toString().substring(0, 10) + "@example.com";
        AppUser staleUser = insertUser(staleEmail, null, "EMAIL", POLICY_VERSION);
        AuthTokenVO stale = createSession(staleUser, LoginType.EMAIL, "IOS", "iPhone16");
        redis.opsForHash().put(keys.session(stale.sid()), "createdAt",
                Instant.now().minus(Duration.ofMinutes(10)).toString());
        setAuth(stale);
        assertEquals(AuthErrorCode.AUTH_1016, assertThrows(AuthException.class,
                () -> accountController.delete(new AccountDeleteRequest(null), request("203.0.113.39")))
                .getErrorCode());
        assertEquals(1, count("SELECT count(*) FROM app_user WHERE user_id=? AND del_flag='0'",
                staleUser.getUserId()));
    }

    private AuthTokenVO createSession(AppUser user, LoginType loginType, String os, String model)
    {
        return sessionService.createSession(user, loginType,
                new DeviceInfo(os, model, "1.0.0", "203.0.113.30"));
    }

    private void setAuth(AuthTokenVO tokens)
    {
        JwtTokenProvider.AccessTokenClaims claims = jwtTokenProvider.parse(tokens.accessToken());
        AuthContext.set(new AuthContext.AuthenticatedUser(
                claims.userId(), claims.userNo(), claims.sid(), claims.jti(), claims.ver()));
    }

    private static MockHttpServletRequest request(String forwardedFor)
    {
        MockHttpServletRequest http = new MockHttpServletRequest();
        http.addHeader("X-Forwarded-For", forwardedFor + ", 10.0.0.1");
        http.setRemoteAddr("127.0.0.1");
        return http;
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
        AppPrivacyPolicy current = policyMapper.selectCurrent();
        assertNotNull(current, "当前隐私政策应可读");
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
            Object param = params[i];
            if (param instanceof LocalDateTime time)
            {
                ps.setTimestamp(i + 1, Timestamp.valueOf(time));
            }
            else
            {
                ps.setObject(i + 1, param);
            }
        }
    }

    private static void loadMapper(Configuration configuration, String resource)
    {
        try (InputStream in = AccountServiceTest.class.getClassLoader().getResourceAsStream(resource))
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
