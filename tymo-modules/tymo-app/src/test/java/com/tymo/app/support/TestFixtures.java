package com.tymo.app.support;

import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.nullable;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.spec.ECGenParameterSpec;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.Savepoint;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Date;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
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
import org.springframework.data.redis.connection.lettuce.LettuceConnectionFactory;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;
import org.springframework.test.web.servlet.request.MockMvcRequestBuilders;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.transaction.support.SimpleTransactionStatus;
import org.springframework.transaction.support.TransactionOperations;
import com.tymo.app.config.GlobalExceptionHandler;
import com.tymo.app.config.JwtProperties;
import com.tymo.app.config.OAuthProperties;
import com.tymo.app.controller.AccountController;
import com.tymo.app.controller.AuthController;
import com.tymo.app.controller.OAuthController;
import com.tymo.app.controller.SessionController;
import com.tymo.app.domain.AuthErrorCode;
import com.tymo.app.domain.AuthException;
import com.tymo.app.mapper.AppAuthLogMapper;
import com.tymo.app.mapper.AppConsentLogMapper;
import com.tymo.app.mapper.AppEmailSendLogMapper;
import com.tymo.app.mapper.AppPrivacyPolicyMapper;
import com.tymo.app.mapper.AppUserMapper;
import com.tymo.app.mapper.AppUserOauthMapper;
import com.tymo.app.security.AuthContext;
import com.tymo.app.security.AuthInterceptor;
import com.tymo.app.security.CryptoService;
import com.tymo.app.security.JwtTokenProvider;
import com.tymo.app.security.RateLimiter;
import com.tymo.app.security.TestSecurityKeys;
import com.tymo.app.service.AccountService;
import com.tymo.app.service.AuthService;
import com.tymo.app.service.ConsentService;
import com.tymo.app.service.EmailCodeService;
import com.tymo.app.service.OAuthAccountMerger;
import com.tymo.app.service.OAuthLoginService;
import com.tymo.app.service.PrivacyPolicyService;
import com.tymo.app.service.SessionService;
import io.jsonwebtoken.JwtBuilder;
import io.jsonwebtoken.Jwts;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;

/**
 * T20 集成/契约测试公共夹具：真实 PostgreSQL（单连接 + 事务回滚）与本地 Redis（随机键前缀），
 * 外部依赖（SES、Google/Apple token 端点）使用可编程替身，Spring MVC 使用 standalone MockMvc + 真实
 * 拦截器/全局异常处理器，覆盖 HTTP 状态、JSON 契约与完整拦截器链路。
 * <p>
 * 每个测试方法独立创建夹具并在 {@link #close()} 回滚数据库事务、清理 Redis 键前缀，测后无残留。
 * 密码、JWT 密钥、AES 密钥、EC 私钥均运行时生成，公钥替身仅在内存中使用，不落盘不写死。
 *
 * @author tymo
 */
public final class TestFixtures implements AutoCloseable
{
    public static final String POLICY_VERSION = "2026.12.1";
    public static final String PASSWORD = "Tymo#Pass2026";
    public static final String CLIENT_IP = "203.0.113.10";
    public static final String APPLE_TOKEN_ENDPOINT = "https://appleid.apple.com/auth/token";
    public static final String APPLE_REVOKE_ENDPOINT = "https://appleid.apple.com/auth/revoke";
    public static final String GOOGLE_CLIENT_ID = "tymo-test-client.apps.googleusercontent.com";
    public static final String GOOGLE_IOS_CLIENT_ID = "tymo-test-ios.apps.googleusercontent.com";
    public static final String APPLE_CLIENT_ID = "com.tymo.app";
    public static final String APPLE_TEAM_ID = "TEAM123456";
    public static final String APPLE_KEY_ID = "APPLEKEY123";
    public static final String GOOGLE_KID = "google-test-kid-1";
    public static final String APPLE_KID = "apple-test-kid-1";

    private static final String DB_URL = System.getenv().getOrDefault(
            "AUTH_TEST_DB_URL", "jdbc:postgresql://localhost:5432/ry_cloud");
    private static final String DB_USER = System.getenv("AUTH_TEST_DB_USER");
    private static final String DB_PASSWORD = System.getenv("AUTH_TEST_DB_PASSWORD");
    private static final Pattern OTP_PATTERN = Pattern.compile("验证码：([0-9]{6})");
    private static final Pattern UUID_PATTERN =
            Pattern.compile("^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$");

    private static final KeyPair GOOGLE_KEYS = generateRsa();
    private static final KeyPair APPLE_ID_TOKEN_KEYS = generateRsa();
    private static final String APPLE_PRIVATE_KEY_PEM = generateApplePrivateKeyPem();

    public final String prefix;
    public final LettuceConnectionFactory connectionFactory;
    public final StringRedisTemplate redis;
    public final RedisKeyFactory keys;
    public final Connection conn;
    public final SqlSession sqlSession;
    public final ObjectMapper objectMapper = new ObjectMapper();

    public final AppUserMapper userMapper;
    public final AppUserOauthMapper userOauthMapper;
    public final AppPrivacyPolicyMapper policyMapper;
    public final AppAuthLogMapper authLogMapper;
    public final AppConsentLogMapper consentLogMapper;
    public final AppEmailSendLogMapper sendLogMapper;

    public final CryptoService cryptoService;
    public final JwtTokenProvider jwtTokenProvider;
    public final RateLimiter rateLimiter;
    public final EmailBlacklist emailBlacklist;
    public final PrivacyPolicyService privacyPolicyService;
    public final SessionService sessionService;
    public final AuditRecorder auditRecorder;
    public final ConsentService consentService;
    public final AuthService authService;
    public final AccountService accountService;
    public final OAuthProperties oauthProperties;
    public final OAuthLoginService oauthLoginService;
    public final FakeAppleHttp appleHttp;
    public final MockMvc mockMvc;

    /** 最近一次成功发信内容（按规范化邮箱存最新一封），SES 替身写入 */
    public final Map<String, VerifyCodeMailTemplate.MailContent> mails = new ConcurrentHashMap<>();
    /** 置为 true 时 SES 发信抛 AUTH-1017，用于契约/错误码用例 */
    public volatile boolean sesFail;

    private TestFixtures() throws Exception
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
                new Environment("t20-it", new JdbcTransactionFactory(),
                        new UnpooledDataSource("org.postgresql.Driver", DB_URL, DB_USER, DB_PASSWORD)));
        loadMapper(configuration, "mapper/app/AppUserMapper.xml");
        loadMapper(configuration, "mapper/app/AppUserOauthMapper.xml");
        loadMapper(configuration, "mapper/app/AppPrivacyPolicyMapper.xml");
        loadMapper(configuration, "mapper/app/AppAuthLogMapper.xml");
        loadMapper(configuration, "mapper/app/AppConsentLogMapper.xml");
        loadMapper(configuration, "mapper/app/AppEmailSendLogMapper.xml");
        SqlSessionFactory factory = new SqlSessionFactoryBuilder().build(configuration);
        sqlSession = factory.openSession(conn);

        userMapper = sqlSession.getMapper(AppUserMapper.class);
        userOauthMapper = sqlSession.getMapper(AppUserOauthMapper.class);
        policyMapper = sqlSession.getMapper(AppPrivacyPolicyMapper.class);
        authLogMapper = sqlSession.getMapper(AppAuthLogMapper.class);
        consentLogMapper = sqlSession.getMapper(AppConsentLogMapper.class);
        sendLogMapper = sqlSession.getMapper(AppEmailSendLogMapper.class);

        JwtProperties jwtProps = TestSecurityKeys.newProperties();
        cryptoService = new CryptoService(jwtProps);
        jwtTokenProvider = new JwtTokenProvider(jwtProps);
        rateLimiter = new RateLimiter(redis, keys);
        emailBlacklist = new EmailBlacklist(redis, keys);
        privacyPolicyService = new PrivacyPolicyService(policyMapper);
        sessionService = new SessionService(redis, jwtTokenProvider, keys);
        auditRecorder = new AuditRecorder(authLogMapper, consentLogMapper);

        TransactionOperations txOps = savepointTxOps(conn);
        SesMailSender sesMailSender = mock(SesMailSender.class);
        when(sesMailSender.send(anyString(), any(VerifyCodeMailTemplate.MailContent.class),
                nullable(String.class)))
                .thenAnswer(invocation -> {
                    if (sesFail)
                    {
                        throw new AuthException(AuthErrorCode.AUTH_1017);
                    }
                    String to = invocation.getArgument(0);
                    VerifyCodeMailTemplate.MailContent content = invocation.getArgument(1);
                    String requestId = invocation.getArgument(2);
                    mails.put(to.trim().toLowerCase(Locale.ROOT), content);
                    return new SesMailSender.SendResult(requestId, "ses-msg-" + UUID.randomUUID(), 1);
                });
        EmailCodeService emailCodeService = new EmailCodeService(redis, keys, cryptoService,
                rateLimiter, sesMailSender, emailBlacklist, sendLogMapper);
        consentService = new ConsentService(userMapper, privacyPolicyService, auditRecorder, txOps);
        authService = new AuthService(userMapper, emailCodeService, privacyPolicyService,
                sessionService, auditRecorder, txOps);

        oauthProperties = new OAuthProperties();
        oauthProperties.setProviders(Map.of("google", googleProvider(), "apple", appleProvider()));

        GoogleTokenVerifier googleVerifier = new GoogleTokenVerifier(oauthProperties,
                kid -> {
                    if (GOOGLE_KID.equals(kid))
                    {
                        return (PublicKey) GOOGLE_KEYS.getPublic();
                    }
                    throw new AuthException(AuthErrorCode.AUTH_1014);
                });
        appleHttp = new FakeAppleHttp();
        AppleClientSecretSigner appleSigner = new AppleClientSecretSigner(oauthProperties);
        AppleTokenClient appleTokenClient = new AppleTokenClient(oauthProperties, appleSigner,
                kid -> {
                    if (APPLE_KID.equals(kid))
                    {
                        return (PublicKey) APPLE_ID_TOKEN_KEYS.getPublic();
                    }
                    throw new AuthException(AuthErrorCode.AUTH_1014);
                }, appleHttp);
        OAuthAccountMerger merger = new OAuthAccountMerger(cryptoService, userMapper,
                userOauthMapper, txOps);
        oauthLoginService = new OAuthLoginService(googleVerifier, appleTokenClient, merger,
                privacyPolicyService, sessionService, userMapper, auditRecorder, txOps);
        accountService = new AccountService(userMapper, userOauthMapper, cryptoService, sessionService,
                rateLimiter, appleTokenClient, privacyPolicyService, auditRecorder, txOps);

        AuthController authController = new AuthController(authService, consentService);
        SessionController sessionController = new SessionController(sessionService, authService);
        AccountController accountController = new AccountController(accountService);
        OAuthController oauthController = new OAuthController(oauthLoginService);
        AuthInterceptor interceptor = new AuthInterceptor(jwtTokenProvider, sessionService, consentService);
        mockMvc = MockMvcBuilders.standaloneSetup(authController, sessionController,
                        accountController, oauthController)
                .setControllerAdvice(new GlobalExceptionHandler())
                .addInterceptors(interceptor)
                .build();
    }

    /** 打开夹具并写入一条当前生效隐私政策（每个用例独立事务，测试结束回滚）。 */
    public static TestFixtures start() throws Exception
    {
        TestFixtures fixtures = new TestFixtures();
        fixtures.insertCurrentPolicy();
        return fixtures;
    }

    // ------------------------------------------------------------------ HTTP 请求辅助

    public MvcResult postJson(String path, String json, String accessToken) throws Exception
    {
        return perform(MockMvcRequestBuilders.post(path).contentType(MediaType.APPLICATION_JSON)
                .content(json), accessToken);
    }

    public MvcResult postJson(String path, String json) throws Exception
    {
        return postJson(path, json, null);
    }

    public MvcResult postJson(String path, Map<String, Object> body, String accessToken) throws Exception
    {
        return postJson(path, objectMapper.writeValueAsString(body), accessToken);
    }

    public MvcResult postJson(String path, Map<String, Object> body) throws Exception
    {
        return postJson(path, body, null);
    }

    public MvcResult get(String path, String accessToken) throws Exception
    {
        return perform(MockMvcRequestBuilders.get(path), accessToken);
    }

    public MvcResult delete(String path, String accessToken) throws Exception
    {
        return perform(MockMvcRequestBuilders.delete(path), accessToken);
    }

    /** POST /api/v1/auth/oauth/google/native（App Google SDK idToken 登录）。 */
    public MvcResult googleNativeLogin(String idToken, String nonce, String deviceOs, String deviceModel)
            throws Exception
    {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("idToken", idToken);
        if (nonce != null)
        {
            body.put("nonce", nonce);
        }
        body.put("deviceOs", deviceOs);
        body.put("deviceModel", deviceModel);
        body.put("appVersion", "1.2.0");
        return postJson("/api/v1/auth/oauth/google/native", body);
    }

    /** POST /api/v1/auth/oauth/apple/native（App Apple SDK identityToken + authorizationCode 登录）。 */
    public MvcResult appleNativeLogin(String identityToken, String authorizationCode, String fullName,
            String nonce, String deviceOs, String deviceModel) throws Exception
    {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("identityToken", identityToken);
        body.put("authorizationCode", authorizationCode);
        if (fullName != null)
        {
            body.put("fullName", fullName);
        }
        if (nonce != null)
        {
            body.put("nonce", nonce);
        }
        body.put("deviceOs", deviceOs);
        body.put("deviceModel", deviceModel);
        body.put("appVersion", "1.2.0");
        return postJson("/api/v1/auth/oauth/apple/native", body);
    }

    public String header(MvcResult result, String name)
    {
        return result.getResponse().getHeader(name);
    }

    private MvcResult perform(MockHttpServletRequestBuilder builder, String accessToken) throws Exception
    {
        builder.header("X-Forwarded-For", CLIENT_IP);
        if (accessToken != null)
        {
            builder.header("Authorization", "Bearer " + accessToken);
        }
        return mockMvc.perform(builder).andReturn();
    }

    public int status(MvcResult result)
    {
        return result.getResponse().getStatus();
    }

    public JsonNode body(MvcResult result) throws Exception
    {
        String text = result.getResponse().getContentAsString(StandardCharsets.UTF_8);
        return text == null || text.isBlank() ? objectMapper.createObjectNode() : objectMapper.readTree(text);
    }

    public String dataString(MvcResult result, String field) throws Exception
    {
        return body(result).path("data").path(field).asString();
    }

    /** 断言成功响应并返回 data 节点。 */
    public JsonNode okData(MvcResult result) throws Exception
    {
        JsonNode json = body(result);
        if (!"0".equals(json.path("code").asString()))
        {
            throw new IllegalStateException("Expected success response but was: " + json);
        }
        return json.path("data");
    }

    // ------------------------------------------------------------------ 业务辅助

    /**
     * 通过真实 HTTP 接口完成邮箱验证码登录（邮箱不存在时服务端自动注册），返回响应 data。
     * 发送前清理同邮箱的 60s 发码冷却键，便于同一用例内多次登录。
     */
    public JsonNode loginEmailCode(String email, String deviceOs, String deviceModel) throws Exception
    {
        String normalized = email.trim().toLowerCase(Locale.ROOT);
        redis.delete(keys.otpCooldown(VerifyCodeMailTemplate.Scene.LOGIN_BY_CODE.name(), normalized));
        JsonNode sent = body(postJson("/api/v1/auth/login/email-code/code", Map.of("email", email)));
        if (!"0".equals(sent.path("code").asString()))
        {
            throw new IllegalStateException("login email-code send failed: " + sent);
        }
        String code = latestCode(email);
        JsonNode result = body(postJson("/api/v1/auth/login/email-code", Map.of(
                "email", email,
                "code", code,
                "deviceOs", deviceOs,
                "deviceModel", deviceModel,
                "appVersion", "1.2.0")));
        if (!"0".equals(result.path("code").asString()))
        {
            throw new IllegalStateException("login failed: " + result);
        }
        return result.path("data");
    }

    public String latestCode(String email)
    {
        VerifyCodeMailTemplate.MailContent content = mails.get(email.trim().toLowerCase(Locale.ROOT));
        if (content == null)
        {
            throw new IllegalStateException("No verification mail captured for " + email);
        }
        Matcher matcher = OTP_PATTERN.matcher(content.textBody());
        if (!matcher.find())
        {
            throw new IllegalStateException("Verification code not found in mail body");
        }
        return matcher.group(1);
    }

    public String googleIdToken(String sub, String email, String nonce, boolean emailVerified)
    {
        return googleIdToken(sub, email, nonce, emailVerified, GOOGLE_CLIENT_ID);
    }

    /** 签发指定 aud 的 Google id_token（nonce 为 null 时不写 nonce 声明）。 */
    public String googleIdToken(String sub, String email, String nonce, boolean emailVerified,
            String audience)
    {
        Instant now = Instant.now();
        JwtBuilder builder = Jwts.builder()
                .header().keyId(GOOGLE_KID).and()
                .issuer("https://accounts.google.com")
                .audience().add(audience).and()
                .subject(sub)
                .issuedAt(Date.from(now))
                .expiration(Date.from(now.plusSeconds(3600)))
                .claim("email_verified", emailVerified)
                .claim("name", "TYMO Google User")
                .claim("picture", "https://example.com/avatar.png");
        if (nonce != null)
        {
            builder.claim("nonce", nonce);
        }
        if (email != null)
        {
            builder.claim("email", email);
        }
        return builder.signWith(GOOGLE_KEYS.getPrivate(), Jwts.SIG.RS256).compact();
    }

    public String appleIdToken(String sub, String email, String nonce, boolean emailVerified,
            boolean privateRelay)
    {
        return appleIdToken(sub, email, nonce, emailVerified, privateRelay, APPLE_CLIENT_ID);
    }

    /** Apple 原生流程 id_token：nonce 声明写入 SHA-256(rawNonce) 小写 hex；rawNonce 为 null 时不写。 */
    public String appleNativeIdToken(String sub, String email, String rawNonce, boolean emailVerified,
            boolean privateRelay)
    {
        return appleIdToken(sub, email, rawNonce == null ? null : sha256Hex(rawNonce),
                emailVerified, privateRelay, APPLE_CLIENT_ID);
    }

    public String appleIdToken(String sub, String email, String nonce, boolean emailVerified,
            boolean privateRelay, String audience)
    {
        Instant now = Instant.now();
        JwtBuilder builder = Jwts.builder()
                .header().keyId(APPLE_KID).and()
                .issuer("https://appleid.apple.com")
                .audience().add(audience).and()
                .subject(sub)
                .issuedAt(Date.from(now))
                .expiration(Date.from(now.plusSeconds(3600)))
                .claim("email_verified", emailVerified)
                .claim("is_private_email", privateRelay ? "true" : "false");
        if (nonce != null)
        {
            builder.claim("nonce", nonce);
        }
        if (email != null)
        {
            builder.claim("email", email);
        }
        return builder.signWith(APPLE_ID_TOKEN_KEYS.getPrivate(), Jwts.SIG.RS256).compact();
    }

    private static String sha256Hex(String raw)
    {
        try
        {
            byte[] digest = MessageDigest.getInstance("SHA-256")
                    .digest(raw.getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(digest);
        }
        catch (Exception ex)
        {
            throw new IllegalStateException("SHA-256 unavailable", ex);
        }
    }

    public static boolean isUuid(String value)
    {
        return value != null && UUID_PATTERN.matcher(value).matches();
    }

    // ------------------------------------------------------------------ 数据准备/查询

    public void insertCurrentPolicy() throws Exception
    {
        executeUpdate("UPDATE app_privacy_policy SET is_current='0' WHERE is_current='1'");
        executeUpdate("INSERT INTO app_privacy_policy (version, effective_time, policy_url, is_current, "
                        + "create_by) VALUES (?, CURRENT_TIMESTAMP, ?, '1', 'APP') "
                        + "ON CONFLICT (version) DO UPDATE SET effective_time=EXCLUDED.effective_time, "
                        + "policy_url=EXCLUDED.policy_url, is_current='1'",
                POLICY_VERSION, "https://example.com/privacy/" + POLICY_VERSION);
    }

    /** 插入邮箱注册用户（BCrypt 加密 {@link #PASSWORD}，已同意当前政策）。 */
    public long insertEmailUser(String email) throws Exception
    {
        return insertUser(email, cryptoService.hashPassword(PASSWORD), "EMAIL", POLICY_VERSION);
    }

    /** 插入任意用户；passwordHash 为 null 表示 OAuth-only 无密码账号。 */
    public long insertUser(String email, String passwordHash, String registerSource, String privacyVersion)
            throws Exception
    {
        String userNo = UUID.randomUUID().toString().replace("-", "");
        try (PreparedStatement ps = conn.prepareStatement(
                "INSERT INTO app_user (user_no, email, password, register_source, status, del_flag, "
                        + "privacy_version, privacy_agreed_at, password_set_at, create_by) "
                        + "VALUES (?, ?, ?, ?, '0', '0', ?, CURRENT_TIMESTAMP, ?, 'APP') RETURNING user_id"))
        {
            ps.setString(1, userNo);
            ps.setString(2, email.trim().toLowerCase(Locale.ROOT));
            ps.setString(3, passwordHash);
            ps.setString(4, registerSource);
            ps.setString(5, privacyVersion);
            if (passwordHash == null)
            {
                ps.setNull(6, java.sql.Types.TIMESTAMP);
            }
            else
            {
                ps.setObject(6, java.time.LocalDateTime.now());
            }
            try (ResultSet rs = ps.executeQuery())
            {
                rs.next();
                long userId = rs.getLong(1);
                sqlSession.clearCache();
                return userId;
            }
        }
    }

    public long userIdByEmail(String email) throws Exception
    {
        String value = queryString("SELECT CAST(user_id AS varchar) FROM app_user WHERE email = ?",
                email.trim().toLowerCase(Locale.ROOT));
        return value == null ? -1L : Long.parseLong(value);
    }

    public int count(String sql, Object... params) throws Exception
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

    public String queryString(String sql, Object... params) throws Exception
    {
        try (PreparedStatement ps = conn.prepareStatement(sql))
        {
            bind(ps, params);
            try (ResultSet rs = ps.executeQuery())
            {
                return rs.next() ? rs.getString(1) : null;
            }
        }
    }

    public List<String> queryStrings(String sql, Object... params) throws Exception
    {
        List<String> values = new ArrayList<>();
        try (PreparedStatement ps = conn.prepareStatement(sql))
        {
            bind(ps, params);
            try (ResultSet rs = ps.executeQuery())
            {
                while (rs.next())
                {
                    values.add(rs.getString(1));
                }
            }
        }
        return values;
    }

    public void executeUpdate(String sql, Object... params) throws Exception
    {
        try (PreparedStatement ps = conn.prepareStatement(sql))
        {
            bind(ps, params);
            ps.executeUpdate();
        }
        sqlSession.clearCache();
    }

    public void clearSqlCache()
    {
        sqlSession.clearCache();
    }

    @Override
    public void close() throws Exception
    {
        AuthContext.clear();
        Exception failure = null;
        try
        {
            if (conn != null && !conn.isClosed())
            {
                conn.rollback();
            }
        }
        catch (Exception ex)
        {
            failure = ex;
        }
        try
        {
            if (sqlSession != null)
            {
                sqlSession.close();
            }
        }
        catch (Exception ex)
        {
            if (failure == null)
            {
                failure = ex;
            }
        }
        try
        {
            if (conn != null && !conn.isClosed())
            {
                conn.close();
            }
        }
        catch (Exception ex)
        {
            if (failure == null)
            {
                failure = ex;
            }
        }
        try
        {
            if (redis != null)
            {
                Set<String> testKeys = redis.keys(prefix + "*");
                if (testKeys != null && !testKeys.isEmpty())
                {
                    redis.delete(testKeys);
                }
            }
        }
        finally
        {
            if (connectionFactory != null)
            {
                connectionFactory.destroy();
            }
        }
        if (failure != null)
        {
            throw failure;
        }
    }

    // ------------------------------------------------------------------ 内部构建

    private static OAuthProperties.ProviderProperties googleProvider()
    {
        OAuthProperties.ProviderProperties google = new OAuthProperties.ProviderProperties();
        google.setJwksUri("https://www.googleapis.com/oauth2/v3/certs");
        google.setClientId(GOOGLE_CLIENT_ID);
        google.setAllowedAudiences(List.of(GOOGLE_CLIENT_ID, GOOGLE_IOS_CLIENT_ID));
        return google;
    }

    private static OAuthProperties.ProviderProperties appleProvider()
    {
        OAuthProperties.ProviderProperties apple = new OAuthProperties.ProviderProperties();
        apple.setTokenEndpoint(APPLE_TOKEN_ENDPOINT);
        apple.setRevokeEndpoint(APPLE_REVOKE_ENDPOINT);
        apple.setJwksUri("https://appleid.apple.com/auth/keys");
        apple.setClientId(APPLE_CLIENT_ID);
        apple.setTeamId(APPLE_TEAM_ID);
        apple.setKeyId(APPLE_KEY_ID);
        apple.setPrivateKey(APPLE_PRIVATE_KEY_PEM);
        apple.setSecretTtlSeconds(3600);
        apple.setAllowedAudiences(List.of(APPLE_CLIENT_ID));
        return apple;
    }

    private static TransactionOperations savepointTxOps(Connection connection)
    {
        return new TransactionOperations()
        {
            @Override
            public <T> T execute(org.springframework.transaction.support.TransactionCallback<T> action)
            {
                Savepoint savepoint;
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

    private static void bind(PreparedStatement ps, Object... params) throws Exception
    {
        for (int i = 0; i < params.length; i++)
        {
            ps.setObject(i + 1, params[i]);
        }
    }

    private static void loadMapper(Configuration configuration, String resource)
    {
        try (InputStream in = TestFixtures.class.getClassLoader().getResourceAsStream(resource))
        {
            assertNotNull(in, "Mapper XML 不存在: " + resource);
            new XMLMapperBuilder(in, configuration, resource, configuration.getSqlFragments()).parse();
        }
        catch (Exception e)
        {
            throw new IllegalStateException("加载 Mapper XML 失败: " + resource, e);
        }
    }

    private static KeyPair generateRsa()
    {
        try
        {
            KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
            generator.initialize(2048);
            return generator.generateKeyPair();
        }
        catch (Exception ex)
        {
            throw new IllegalStateException("Failed to generate test RSA key pair", ex);
        }
    }

    private static String generateApplePrivateKeyPem()
    {
        try
        {
            KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
            generator.initialize(new ECGenParameterSpec("secp256r1"));
            PrivateKey key = generator.generateKeyPair().getPrivate();
            String base64 = Base64.getMimeEncoder(64, "\n".getBytes(StandardCharsets.US_ASCII))
                    .encodeToString(key.getEncoded());
            return "-----BEGIN PRIVATE KEY-----\n" + base64 + "\n-----END PRIVATE KEY-----";
        }
        catch (Exception ex)
        {
            throw new IllegalStateException("Failed to generate test Apple private key", ex);
        }
    }

    // ------------------------------------------------------------------ 外部依赖替身

    /** Apple token/revoke 端点替身：记录请求表单，按用例切换成功/错误/传输失败响应。 */
    public static final class FakeAppleHttp implements AppleTokenClient.HttpTransport
    {
        public volatile String lastUrl;
        public volatile Map<String, String> lastForm = Map.of();
        public volatile int status = 200;
        public volatile String body = "{}";
        public volatile boolean ioFail;
        public volatile int calls;

        public void respondExchange(String idToken, String refreshToken)
        {
            StringBuilder json = new StringBuilder(
                    "{\"access_token\":\"apple-access\",\"expires_in\":3600,\"token_type\":\"Bearer\"");
            if (idToken != null)
            {
                json.append(",\"id_token\":\"").append(idToken).append('"');
            }
            if (refreshToken != null)
            {
                json.append(",\"refresh_token\":\"").append(refreshToken).append('"');
            }
            json.append('}');
            this.status = 200;
            this.ioFail = false;
            this.body = json.toString();
        }

        public void respondError(int status, String body)
        {
            this.status = status;
            this.body = body;
            this.ioFail = false;
        }

        public void reset()
        {
            lastUrl = null;
            lastForm = Map.of();
            status = 200;
            body = "{}";
            ioFail = false;
            calls = 0;
        }

        @Override
        public AppleTokenClient.HttpResult postForm(String url, Map<String, String> form)
        {
            this.calls++;
            this.lastUrl = url;
            this.lastForm = new LinkedHashMap<>(form);
            if (ioFail)
            {
                throw new IllegalStateException("network unreachable");
            }
            return new AppleTokenClient.HttpResult(status, body);
        }
    }
}
