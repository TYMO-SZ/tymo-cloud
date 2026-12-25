package com.tymo.app.service;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.nullable;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.io.InputStream;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.util.HashMap;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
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
import org.springframework.dao.DuplicateKeyException;
import org.springframework.data.redis.connection.lettuce.LettuceConnectionFactory;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.transaction.support.SimpleTransactionStatus;
import org.springframework.transaction.support.TransactionCallback;
import org.springframework.transaction.support.TransactionOperations;
import com.tymo.app.config.JwtProperties;
import com.tymo.app.controller.AuthController;
import com.tymo.app.domain.AuthErrorCode;
import com.tymo.app.domain.AuthException;
import com.tymo.app.domain.LoginType;
import com.tymo.app.domain.entity.AppUser;
import com.tymo.app.dto.request.LoginEmailCodeCodeRequest;
import com.tymo.app.dto.request.LoginEmailCodeRequest;
import com.tymo.app.dto.response.ApiResponse;
import com.tymo.app.dto.response.AuthResultVO;
import com.tymo.app.dto.response.AuthTokenVO;
import com.tymo.app.mapper.AppAuthLogMapper;
import com.tymo.app.mapper.AppConsentLogMapper;
import com.tymo.app.mapper.AppEmailSendLogMapper;
import com.tymo.app.mapper.AppPrivacyPolicyMapper;
import com.tymo.app.mapper.AppUserMapper;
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
 * 邮箱验证码登录（登录即自动注册）服务层验收：真实 PostgreSQL（单连接事务回滚）+ 真实 Redis
 * （随机键前缀），SES 用 Mockito 替身并从邮件正文提取验证码；测后无数据残留。
 *
 * @author tymo
 */
class AuthServiceLoginTest
{
    private static final String POLICY_VERSION = "2026.12.1";
    private static final String DB_URL = System.getenv().getOrDefault(
            "AUTH_TEST_DB_URL", "jdbc:postgresql://localhost:5432/ry_cloud");
    private static final String DB_USER = System.getenv("AUTH_TEST_DB_USER");
    private static final String DB_PASSWORD = System.getenv("AUTH_TEST_DB_PASSWORD");
    private static final Pattern OTP_IN_TEXT = Pattern.compile("验证码：([0-9]{6})");

    private final String email = "t12-" + UUID.randomUUID().toString().substring(0, 12) + "@example.com";
    private final DeviceInfo device = new DeviceInfo("IOS", "iPhone16", "1.2.0", "203.0.113.11");
    private final Map<String, VerifyCodeMailTemplate.MailContent> mails = new HashMap<>();

    private LettuceConnectionFactory connectionFactory;
    private StringRedisTemplate redis;
    private RedisKeyFactory keys;
    private Connection conn;
    private AutoCloseable dbSession;
    private SqlSession sqlSession;
    private SesMailSender sesMailSender;
    private boolean sesFail;
    private AuthService authService;
    private AuthController authController;
    private SessionService sessionService;
    private JwtTokenProvider jwtTokenProvider;
    private CryptoService cryptoService;
    private EmailBlacklist emailBlacklist;
    private AppUserMapper userMapper;
    private String prefix;

    @BeforeEach
    void setUp() throws Exception
    {
        prefix = RedisKeyFactory.DEFAULT_PREFIX + "test:" + UUID.randomUUID() + ":";
        connectionFactory = new LettuceConnectionFactory("127.0.0.1", 6379);
        connectionFactory.afterPropertiesSet();
        redis = new StringRedisTemplate(connectionFactory);
        redis.afterPropertiesSet();
        keys = new RedisKeyFactory(prefix);

        conn = DriverManager.getConnection(DB_URL, DB_USER, DB_PASSWORD);
        conn.setAutoCommit(false);
        Configuration configuration = new Configuration(
                new Environment("t12-test", new JdbcTransactionFactory(),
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
        cryptoService = new CryptoService(props);
        jwtTokenProvider = new JwtTokenProvider(props);
        RateLimiter rateLimiter = new RateLimiter(redis, keys);
        emailBlacklist = new EmailBlacklist(redis, keys);
        sesMailSender = mock(SesMailSender.class);
        when(sesMailSender.send(anyString(), any(), nullable(String.class)))
                .thenAnswer(invocation -> {
                    if (sesFail)
                    {
                        throw new AuthException(AuthErrorCode.AUTH_1017);
                    }
                    String to = invocation.getArgument(0);
                    VerifyCodeMailTemplate.MailContent content = invocation.getArgument(1);
                    String requestId = invocation.getArgument(2);
                    mails.put(to.trim().toLowerCase(Locale.ROOT), content);
                    return new SesMailSender.SendResult(requestId, "ses-message-" + UUID.randomUUID(), 1);
                });

        AuditRecorder auditRecorder = new AuditRecorder(authLogMapper, consentLogMapper);
        EmailCodeService emailCodeService = new EmailCodeService(
                redis, keys, cryptoService, rateLimiter, sesMailSender, emailBlacklist, sendLogMapper);
        PrivacyPolicyService privacyPolicyService = new PrivacyPolicyService(policyMapper);
        sessionService = new SessionService(redis, jwtTokenProvider, keys);
        TransactionOperations txOps = savepointTxOps(conn);
        authService = new AuthService(userMapper, emailCodeService, privacyPolicyService,
                sessionService, auditRecorder, txOps);
        authController = new AuthController(authService,
                new ConsentService(userMapper, privacyPolicyService, auditRecorder, txOps));
    }

    @AfterEach
    void tearDown() throws Exception
    {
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
    void sendCodeToUnknownEmailThenLoginAutoRegistersAndCreatesSession() throws Exception
    {
        MockHttpServletRequest http = request("203.0.113.11, 10.0.0.1");
        String rawInput = "  " + email.toUpperCase(Locale.ROOT) + " ";

        ApiResponse<Void> sent = authController.sendLoginCode(
                new LoginEmailCodeCodeRequest(rawInput), http);
        assertEquals(ApiResponse.OK_CODE, sent.getCode());
        assertNotNull(sent.getTraceId());
        verify(sesMailSender).send(anyString(), any(), anyString());
        assertEquals("TYMO App 登录验证码", mails.get(email).subject());
        assertEquals(1, count("SELECT count(*) FROM app_email_send_log WHERE email=? "
                + "AND scene='LOGIN_BY_CODE' AND status='0' AND ipaddr='203.0.113.11'", email));

        String code = extractOtp(mails.get(email).textBody());
        ApiResponse<AuthResultVO> response = authController.loginByEmailCode(
                new LoginEmailCodeRequest(rawInput, code, "IOS", "iPhone16", "1.2.0"), http);
        assertEquals(ApiResponse.OK_CODE, response.getCode());
        AuthResultVO result = response.getData();
        assertEquals(email, result.user().email());
        assertEquals("EMAIL", result.user().registerSource());
        assertTrue(result.user().needConsent(), "自动注册的新账号首次登录应提示同意隐私政策");
        assertNull(result.user().privacyVersion());
        assertNotNull(result.user().userId());
        assertNotNull(jwtTokenProvider.parse(result.accessToken()));
        assertDoesNotThrow(() -> sessionService.assertSessionValid(
                jwtTokenProvider.parse(result.accessToken())));

        // 落库：无密码、无 password_set_at、注册来源 EMAIL、最近登录信息与审计
        assertEquals(1, count("SELECT count(*) FROM app_user WHERE user_id=? AND email=? AND password IS NULL "
                + "AND password_set_at IS NULL AND privacy_version IS NULL AND privacy_agreed_at IS NULL "
                + "AND register_source='EMAIL' AND status='0' AND del_flag='0' AND last_login_ip=? "
                + "AND last_login_time IS NOT NULL", result.user().userId(), email, "203.0.113.11"));
        assertEquals(1, count("SELECT count(*) FROM app_auth_log WHERE login_type='REGISTER' "
                + "AND status='0' AND user_id=? AND identifier=?", result.user().userId(), email));
        assertEquals(1, count("SELECT count(*) FROM app_auth_log WHERE login_type='EMAIL' "
                + "AND status='0' AND user_id=? AND identifier=?", result.user().userId(), email));
        assertNull(redis.opsForValue().get(keys.otpCode(
                VerifyCodeMailTemplate.Scene.LOGIN_BY_CODE.name(), email)));
    }

    @Test
    void existingUserLoginKeepsAccountAndConsumesCodeOnce() throws Exception
    {
        insertUser(email, null, "0", "0", POLICY_VERSION);
        MockHttpServletRequest http = request("203.0.113.11");
        String code = sendAndCapture(email, http);

        AuthResultVO result = authController.loginByEmailCode(
                new LoginEmailCodeRequest(email, code, "IOS", "iPhone16", "1.2.0"), http).getData();
        assertFalse(result.user().needConsent());
        assertEquals(POLICY_VERSION, result.user().privacyVersion());
        assertEquals(1, count("SELECT count(*) FROM app_user WHERE email=?", email));
        assertEquals(1, count("SELECT count(*) FROM app_auth_log WHERE login_type='EMAIL' "
                + "AND status='0' AND identifier=?", email));
        assertEquals(0, count("SELECT count(*) FROM app_auth_log WHERE login_type='REGISTER' "
                + "AND identifier=?", email));

        // 验证码一次性：再次提交同一验证码 AUTH-1004 并写失败审计
        AuthException replay = assertThrows(AuthException.class, () -> authController.loginByEmailCode(
                new LoginEmailCodeRequest(email, code, "IOS", "iPhone16", "1.2.0"), http));
        assertEquals(AuthErrorCode.AUTH_1004, replay.getErrorCode());
        assertEquals(1, count("SELECT count(*) FROM app_auth_log WHERE status='1' "
                + "AND fail_reason='AUTH-1004' AND identifier=?", email));

        // 错误验证码同样原子销毁当前验证码：随后提交正确码也不可用
        redis.delete(keys.otpCooldown(VerifyCodeMailTemplate.Scene.LOGIN_BY_CODE.name(), email));
        String secondCode = sendAndCapture(email, http);
        String wrongCode = wrongCode(secondCode);
        assertEquals(AuthErrorCode.AUTH_1004, assertThrows(AuthException.class,
                () -> authController.loginByEmailCode(new LoginEmailCodeRequest(email, wrongCode,
                        "IOS", "iPhone16", "1.2.0"), http)).getErrorCode());
        assertEquals(AuthErrorCode.AUTH_1004, assertThrows(AuthException.class,
                () -> authController.loginByEmailCode(new LoginEmailCodeRequest(email, secondCode,
                        "IOS", "iPhone16", "1.2.0"), http)).getErrorCode());
    }

    @Test
    void loginReturnsNeedConsentWhenPolicyVersionOutdated() throws Exception
    {
        insertUser(email, null, "0", "0", "2025.01.1");
        MockHttpServletRequest http = request("203.0.113.11");
        String code = sendAndCapture(email, http);
        AuthResultVO result = authController.loginByEmailCode(
                new LoginEmailCodeRequest(email, code, "IOS", "iPhone16", "1.2.0"), http).getData();
        assertTrue(result.user().needConsent());
        assertNotNull(result.accessToken(), "需同意政策时仍应允许登录以访问 /consent");
    }

    @Test
    void disabledAndDeletedAccountsRejected() throws Exception
    {
        String disabledEmail = "t12-dis-" + UUID.randomUUID().toString().substring(0, 8) + "@example.com";
        String deletedEmail = "t12-del-" + UUID.randomUUID().toString().substring(0, 8) + "@example.com";
        insertUser(disabledEmail, null, "1", "0", POLICY_VERSION);
        insertUser(deletedEmail, null, "0", "2", POLICY_VERSION);
        MockHttpServletRequest http = request("203.0.113.11");

        assertEquals(AuthErrorCode.AUTH_1002, assertThrows(AuthException.class, () -> authController
                .sendLoginCode(new LoginEmailCodeCodeRequest(disabledEmail), http)).getErrorCode());
        assertEquals(AuthErrorCode.AUTH_1002, assertThrows(AuthException.class, () -> authController
                .sendLoginCode(new LoginEmailCodeCodeRequest(deletedEmail), http)).getErrorCode());
        assertEquals(AuthErrorCode.AUTH_1002, assertThrows(AuthException.class, () -> authController
                .loginByEmailCode(new LoginEmailCodeRequest(disabledEmail, "123456", "IOS", "iPhone16", "1.2.0"),
                        http)).getErrorCode());
        assertEquals(AuthErrorCode.AUTH_1002, assertThrows(AuthException.class, () -> authController
                .loginByEmailCode(new LoginEmailCodeRequest(deletedEmail, "123456", "IOS", "iPhone16", "1.2.0"),
                        http)).getErrorCode());
        assertEquals(4, count("SELECT count(*) FROM app_auth_log WHERE status='1' "
                + "AND fail_reason='AUTH-1002' AND identifier IN (?, ?)", disabledEmail, deletedEmail));

        // 参数防御：非法邮箱 / 空请求
        assertThrows(IllegalArgumentException.class, () -> authController.sendLoginCode(
                new LoginEmailCodeCodeRequest("not-an-email"), http));
        assertThrows(IllegalArgumentException.class, () -> authService.loginByEmailCode(null, device));
        assertThrows(IllegalArgumentException.class, () -> authService.loginByEmailCode(
                new LoginEmailCodeRequest("not-an-email", "123456", null, null, null), device));
    }

    @Test
    void loginCodeRateLimitBlacklistAndSesFailureBlockSending() throws Exception
    {
        insertUser(email, null, "0", "0", POLICY_VERSION);
        MockHttpServletRequest http = request("203.0.113.11");
        LoginEmailCodeCodeRequest codeRequest = new LoginEmailCodeCodeRequest(email);

        authController.sendLoginCode(codeRequest, http);
        assertEquals(AuthErrorCode.AUTH_1005, assertThrows(AuthException.class,
                () -> authController.sendLoginCode(codeRequest, http)).getErrorCode());
        assertEquals(1, count("SELECT count(*) FROM app_auth_log WHERE status='1' "
                + "AND fail_reason='AUTH-1005' AND identifier=?", email));

        redis.delete(keys.otpCooldown(VerifyCodeMailTemplate.Scene.LOGIN_BY_CODE.name(), email));
        emailBlacklist.block(email, "MANUAL");
        assertEquals(AuthErrorCode.AUTH_1015, assertThrows(AuthException.class,
                () -> authController.sendLoginCode(codeRequest, http)).getErrorCode());
        assertEquals(1, count("SELECT count(*) FROM app_auth_log WHERE status='1' "
                + "AND fail_reason='AUTH-1015' AND identifier=?", email));

        String mailDown = "t12-ses-" + UUID.randomUUID().toString().substring(0, 8) + "@example.com";
        sesFail = true;
        assertEquals(AuthErrorCode.AUTH_1017, assertThrows(AuthException.class,
                () -> authController.sendLoginCode(new LoginEmailCodeCodeRequest(mailDown), http))
                .getErrorCode());
        sesFail = false;
        assertEquals(1, count("SELECT count(*) FROM app_email_send_log WHERE email=? AND status='1' "
                + "AND fail_reason='SES_UNAVAILABLE'", mailDown));
        assertEquals(1, count("SELECT count(*) FROM app_auth_log WHERE status='1' "
                + "AND fail_reason='AUTH-1017' AND identifier=?", mailDown));
    }

    @Test
    void duplicateKeyRaceDuringAutoRegisterFallsBackToExistingUser()
    {
        String raceEmail = "t12-race@example.com";
        AppUser existing = new AppUser();
        existing.setUserId(7L);
        existing.setUserNo("race-user-no");
        existing.setEmail(raceEmail);
        existing.setRegisterSource("EMAIL");
        existing.setStatus("0");
        existing.setDelFlag("0");
        existing.setPrivacyVersion(POLICY_VERSION);

        AppUserMapper mockUserMapper = mock(AppUserMapper.class);
        EmailCodeService mockEmailCodeService = mock(EmailCodeService.class);
        PrivacyPolicyService mockPolicyService = mock(PrivacyPolicyService.class);
        SessionService mockSessionService = mock(SessionService.class);
        AuditRecorder mockAudit = mock(AuditRecorder.class);
        when(mockUserMapper.selectByEmail(raceEmail)).thenReturn(null, existing);
        doThrow(new DuplicateKeyException("duplicate email")).when(mockUserMapper).insert(any(AppUser.class));
        when(mockPolicyService.needConsent(POLICY_VERSION)).thenReturn(false);
        when(mockSessionService.createSession(any(AppUser.class), any(LoginType.class), any(DeviceInfo.class)))
                .thenReturn(new AuthTokenVO("access", "refresh", 7200L, "sid-race"));
        TransactionOperations directTx = new TransactionOperations()
        {
            @Override
            public <T> T execute(TransactionCallback<T> action)
            {
                return action.doInTransaction(new SimpleTransactionStatus());
            }
        };
        AuthService service = new AuthService(mockUserMapper, mockEmailCodeService, mockPolicyService,
                mockSessionService, mockAudit, directTx);

        AuthResultVO result = service.loginByEmailCode(
                new LoginEmailCodeRequest(raceEmail, "123456", "IOS", "iPhone16", "1.2.0"), device);

        assertEquals(7L, result.user().userId());
        assertEquals("access", result.accessToken());
        assertFalse(result.user().needConsent());
        verify(mockSessionService).createSession(any(AppUser.class), any(LoginType.class), any(DeviceInfo.class));
    }

    private String sendAndCapture(String target, MockHttpServletRequest http)
    {
        mails.remove(target);
        authController.sendLoginCode(new LoginEmailCodeCodeRequest(target), http);
        return extractOtp(mails.get(target).textBody());
    }

    private static String extractOtp(String textBody)
    {
        Matcher matcher = OTP_IN_TEXT.matcher(textBody);
        assertTrue(matcher.find(), "邮件正文应包含 6 位验证码");
        return matcher.group(1);
    }

    private static String wrongCode(String code)
    {
        char first = code.charAt(0);
        char replacement = first == '9' ? '0' : (char) (first + 1);
        return replacement + code.substring(1);
    }

    private static MockHttpServletRequest request(String forwardedFor)
    {
        MockHttpServletRequest http = new MockHttpServletRequest();
        http.addHeader("X-Forwarded-For", forwardedFor);
        http.setRemoteAddr("127.0.0.1");
        return http;
    }

    private static TransactionOperations savepointTxOps(Connection connection)
    {
        return new TransactionOperations()
        {
            @Override
            public <T> T execute(TransactionCallback<T> action)
            {
                java.sql.Savepoint savepoint;
                try
                {
                    savepoint = connection.setSavepoint();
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
                        connection.rollback(savepoint);
                    }
                    catch (Exception rollbackError)
                    {
                        e.addSuppressed(rollbackError);
                    }
                    throw e;
                }
            }
        };
    }

    private void insertUser(String userEmail, String encodedPassword, String status,
            String delFlag, String privacyVersion) throws Exception
    {
        try (PreparedStatement ps = conn.prepareStatement(
                "INSERT INTO app_user (user_no, email, password, register_source, status, del_flag, "
                        + "privacy_version, password_set_at, create_by) VALUES (?, ?, ?, 'EMAIL', ?, ?, ?, ?, 'APP')"))
        {
            ps.setString(1, UUID.randomUUID().toString().replace("-", ""));
            ps.setString(2, userEmail);
            ps.setString(3, encodedPassword);
            ps.setString(4, status);
            ps.setString(5, delFlag);
            ps.setString(6, privacyVersion);
            ps.setObject(7, encodedPassword == null ? null : java.time.LocalDateTime.now());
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

    private static void bind(PreparedStatement ps, Object... params) throws Exception
    {
        for (int i = 0; i < params.length; i++)
        {
            ps.setObject(i + 1, params[i]);
        }
    }

    private static void loadMapper(Configuration configuration, String resource)
    {
        try (InputStream in = AuthServiceLoginTest.class.getClassLoader().getResourceAsStream(resource))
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
