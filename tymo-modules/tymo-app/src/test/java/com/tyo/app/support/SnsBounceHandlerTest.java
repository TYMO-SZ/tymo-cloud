package com.tymo.app.support;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.nullable;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;

import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;
import java.time.Instant;
import java.time.LocalDateTime;
import java.util.Base64;
import java.util.List;
import java.util.Map;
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
import tools.jackson.databind.ObjectMapper;
import tools.jackson.databind.node.ObjectNode;
import com.tymo.app.config.SnsProperties;
import com.tymo.app.domain.AuthErrorCode;
import com.tymo.app.domain.AuthException;
import com.tymo.app.domain.entity.AppEmailSendLog;
import com.tymo.app.mapper.AppEmailSendLogMapper;
import com.tymo.app.security.CryptoService;
import com.tymo.app.security.RateLimiter;
import com.tymo.app.security.TestSecurityKeys;
import com.tymo.app.service.EmailCodeService;

/**
 * T10 验收：SNS 签名与 Topic ARN 校验、硬退信/投诉黑名单、发信日志落库与标记、发码拦截（SC-1、SC-10）。
 * <p>
 * 运行时生成 RSA 密钥对做真实 SHA1withRSA 验签，私钥不落库不入库；
 * 使用本地 Redis（随机前缀）与本地 PostgreSQL（事务回滚）做真实验证。
 *
 * @author tymo
 */
class SnsBounceHandlerTest
{
    private static final String TOPIC_ARN = "arn:aws:sns:us-east-1:123456789012:tymo-app-ses-bounce";
    private static final String CERT_URL =
            "https://sns.us-east-1.amazonaws.com/SimpleNotificationService-test.pem";
    private static final String DB_URL = System.getenv().getOrDefault(
            "AUTH_TEST_DB_URL", "jdbc:postgresql://localhost:5432/ry_cloud");

    private final ObjectMapper json = new ObjectMapper();

    private KeyPair keyPair;
    private LettuceConnectionFactory connectionFactory;
    private StringRedisTemplate redis;
    private RedisKeyFactory keys;
    private EmailBlacklist emailBlacklist;
    private SnsProperties properties;
    private AppEmailSendLogMapper sendLogMapper;
    private SnsBounceHandler handler;
    private SqlSession sqlSession;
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
        emailBlacklist = new EmailBlacklist(redis, keys);

        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(2048);
        keyPair = generator.generateKeyPair();

        properties = new SnsProperties();
        properties.setEnabled(true);
        properties.setTopicArn(TOPIC_ARN);
        sendLogMapper = mock(AppEmailSendLogMapper.class);
        handler = newHandler(sendLogMapper, certUrl -> keyPair.getPublic());
        cleanup();
    }

    @AfterEach
    void tearDown()
    {
        if (sqlSession != null)
        {
            sqlSession.rollback();
            sqlSession.close();
            sqlSession = null;
        }
        cleanup();
        connectionFactory.destroy();
    }

    @Test
    void hardBounceBlocksEmailMarksLogAndRejectsCodeSend() throws Exception
    {
        initDb();
        insertSuccessLog("user@example.com", "REGISTER");
        String messageId = "msg-bounce-" + UUID.randomUUID();
        String body = envelope("Notification", permanentBounce("User@Example.COM"), messageId,
                TOPIC_ARN, Instant.now().toString(), null, CERT_URL);

        handler.handle(headers("Notification"), body);

        assertTrue(emailBlacklist.isBlocked("user@example.com"));
        AuthException blocked = assertThrows(AuthException.class,
                () -> emailBlacklist.assertNotBlocked("user@example.com"));
        assertEquals(AuthErrorCode.AUTH_1015, blocked.getErrorCode());
        assertTrue(redis.hasKey(keys.snsMessage(messageId)));

        List<AppEmailSendLog> logs = sendLogMapper.selectByEmail("user@example.com", 10);
        assertEquals(1, logs.size());
        assertEquals("1", logs.get(0).getStatus());
        assertEquals(SnsBounceHandler.REASON_BOUNCE, logs.get(0).getFailReason());

        // 硬退信后发码被拦截，且不触发 SES 发信
        SesMailSender mailSender = mock(SesMailSender.class);
        EmailCodeService codeService = new EmailCodeService(redis, keys,
                new CryptoService(TestSecurityKeys.newProperties()), new RateLimiter(redis, keys),
                mailSender, emailBlacklist, sendLogMapper);
        AuthException codeBlocked = assertThrows(AuthException.class,
                () -> codeService.sendCode(VerifyCodeMailTemplate.Scene.REGISTER, "user@example.com", "10.0.0.1"));
        assertEquals(AuthErrorCode.AUTH_1015, codeBlocked.getErrorCode());
        verify(mailSender, never()).send(anyString(), any(), nullable(String.class));
    }

    @Test
    void transientBounceDoesNotBlockEmailOrMarkLog() throws Exception
    {
        initDb();
        insertSuccessLog("soft@example.com", "LOGIN_BY_CODE");
        String inner = json.createObjectNode()
                .put("notificationType", "Bounce")
                .set("bounce", json.createObjectNode()
                        .put("bounceType", "Transient")
                        .set("bouncedRecipients", json.createArrayNode()
                                .add(json.createObjectNode().put("emailAddress", "soft@example.com"))))
                .toString();
        String body = envelope("Notification", inner, "msg-transient-" + UUID.randomUUID(),
                TOPIC_ARN, Instant.now().toString(), null, CERT_URL);

        handler.handle(headers("Notification"), body);

        assertFalse(emailBlacklist.isBlocked("soft@example.com"));
        assertEquals("0", sendLogMapper.selectByEmail("soft@example.com", 10).get(0).getStatus());
    }

    @Test
    void complaintBlocksEmailAndMarksComplaintReason() throws Exception
    {
        initDb();
        insertSuccessLog("spam@example.com", "LOGIN_BY_CODE");
        String inner = json.createObjectNode()
                .put("notificationType", "Complaint")
                .set("complaint", json.createObjectNode()
                        .set("complainedRecipients", json.createArrayNode()
                                .add(json.createObjectNode().put("emailAddress", "Spam@Example.COM"))))
                .toString();
        String body = envelope("Notification", inner, "msg-complaint-" + UUID.randomUUID(),
                TOPIC_ARN, Instant.now().toString(), null, CERT_URL);

        handler.handle(headers("Notification"), body);

        assertTrue(emailBlacklist.isBlocked("spam@example.com"));
        List<AppEmailSendLog> logs = sendLogMapper.selectByEmail("spam@example.com", 10);
        assertEquals(SnsBounceHandler.REASON_COMPLAINT, logs.get(0).getFailReason());
        assertDoesNotThrow(() -> emailBlacklist.unblock("spam@example.com"));
        assertFalse(emailBlacklist.isBlocked("spam@example.com"));
    }

    @Test
    void forgedSignatureIsRejectedWithoutBlocking() throws Exception
    {
        String body = envelope("Notification", permanentBounce("victim@example.com"),
                "msg-forged-" + UUID.randomUUID(), TOPIC_ARN, Instant.now().toString(),
                Base64.getEncoder().encodeToString("fake-signature".getBytes(StandardCharsets.UTF_8)), CERT_URL);

        assertThrows(SecurityException.class, () -> handler.handle(headers("Notification"), body));
        assertFalse(emailBlacklist.isBlocked("victim@example.com"));
    }

    @Test
    void wrongTopicArnStaleTimestampAndSubscriptionTypeAreRejected() throws Exception
    {
        String now = Instant.now().toString();
        String wrongTopic = envelope("Notification", permanentBounce("victim@example.com"),
                "msg-topic-" + UUID.randomUUID(), "arn:aws:sns:us-east-1:999999999999:other-topic",
                now, null, CERT_URL);
        assertThrows(SecurityException.class, () -> handler.handle(headers("Notification"), wrongTopic));

        String stale = envelope("Notification", permanentBounce("victim@example.com"),
                "msg-stale-" + UUID.randomUUID(), TOPIC_ARN, Instant.now().minusSeconds(3600).toString(),
                null, CERT_URL);
        assertThrows(SecurityException.class, () -> handler.handle(headers("Notification"), stale));

        String subscription = envelope("SubscriptionConfirmation", "Please confirm",
                "msg-sub-" + UUID.randomUUID(), TOPIC_ARN, now, null, CERT_URL);
        assertThrows(SecurityException.class, () -> handler.handle(headers("SubscriptionConfirmation"), subscription));

        assertFalse(emailBlacklist.isBlocked("victim@example.com"));
    }

    @Test
    void duplicatedMessageIdIsProcessedOnlyOnce() throws Exception
    {
        String messageId = "msg-dup-" + UUID.randomUUID();
        String body = envelope("Notification", permanentBounce("first@example.com"),
                messageId, TOPIC_ARN, Instant.now().toString(), null, CERT_URL);
        handler.handle(headers("Notification"), body);
        assertTrue(emailBlacklist.isBlocked("first@example.com"));
        emailBlacklist.unblock("first@example.com");

        // 同一 MessageId 重放：不应再次拉黑新收件人
        String replay = envelope("Notification", permanentBounce("second@example.com"),
                messageId, TOPIC_ARN, Instant.now().toString(), null, CERT_URL);
        handler.handle(headers("Notification"), replay);
        assertFalse(emailBlacklist.isBlocked("second@example.com"));
    }

    @Test
    void defaultResolverRejectsUnsafeCertificateUrls()
    {
        SnsBounceHandler.DefaultPublicKeyResolver resolver =
                new SnsBounceHandler.DefaultPublicKeyResolver(properties);
        for (String bad : List.of(
                "https://evil.example.com/cert.pem",
                "http://sns.us-east-1.amazonaws.com/cert.pem",
                "https://sns.us-east-1.amazonaws.com.evil.com/cert.pem",
                "https://sns.us-east-1.amazonaws.com/cert.pem?redirect=1"))
        {
            assertThrows(SecurityException.class, () -> resolver.resolve(bad));
        }
    }

    private SnsBounceHandler newHandler(AppEmailSendLogMapper mapper,
            SnsBounceHandler.PublicKeyResolver resolver)
    {
        return new SnsBounceHandler(properties, mapper, emailBlacklist, redis, keys, resolver);
    }

    private void initDb()
    {
        String dbUser = System.getenv("AUTH_TEST_DB_USER");
        String dbPassword = System.getenv("AUTH_TEST_DB_PASSWORD");
        org.junit.jupiter.api.Assumptions.assumeTrue(dbUser != null && dbPassword != null,
                "设置 AUTH_TEST_DB_USER / AUTH_TEST_DB_PASSWORD 后执行数据库冒烟测试");
        UnpooledDataSource dataSource =
                new UnpooledDataSource("org.postgresql.Driver", DB_URL, dbUser, dbPassword);
        Environment env = new Environment("test", new JdbcTransactionFactory(), dataSource);
        Configuration configuration = new Configuration(env);
        try (java.io.InputStream in = getClass().getClassLoader()
                .getResourceAsStream("mapper/app/AppEmailSendLogMapper.xml"))
        {
            XMLMapperBuilder builder = new XMLMapperBuilder(in, configuration,
                    "mapper/app/AppEmailSendLogMapper.xml", configuration.getSqlFragments());
            builder.parse();
        }
        catch (Exception ex)
        {
            throw new IllegalStateException("Failed to load AppEmailSendLogMapper.xml", ex);
        }
        SqlSessionFactory factory = new SqlSessionFactoryBuilder().build(configuration);
        sqlSession = factory.openSession(false);
        sendLogMapper = sqlSession.getMapper(AppEmailSendLogMapper.class);
        handler = newHandler(sendLogMapper, certUrl -> keyPair.getPublic());
    }

    private void insertSuccessLog(String email, String scene)
    {
        AppEmailSendLog log = new AppEmailSendLog();
        log.setEmail(email);
        log.setScene(scene);
        log.setIpaddr("10.0.0.1");
        log.setStatus("0");
        log.setSendTime(LocalDateTime.now());
        log.setRequestId("req-" + UUID.randomUUID());
        sendLogMapper.insert(log);
    }

    private static String permanentBounce(String email)
    {
        return "{\"notificationType\":\"Bounce\",\"bounce\":{\"bounceType\":\"Permanent\","
                + "\"bouncedRecipients\":[{\"emailAddress\":\"" + email + "\"}]}}";
    }

    private static Map<String, String> headers(String type)
    {
        return Map.of("x-amz-sns-message-type", type);
    }

    private String envelope(String type, String innerMessage, String messageId, String topicArn,
            String timestamp, String signatureOverride, String certUrl) throws Exception
    {
        ObjectNode envelope = json.createObjectNode();
        envelope.put("Type", type);
        envelope.put("MessageId", messageId);
        envelope.put("TopicArn", topicArn);
        envelope.put("Timestamp", timestamp);
        envelope.put("SignatureVersion", "1");
        envelope.put("SigningCertURL", certUrl);
        envelope.put("Message", innerMessage);
        if ("Notification".equals(type))
        {
            envelope.put("Subject", "Amazon SES Email Event Notification");
        }
        String canonical = SnsBounceHandler.canonicalString(envelope, type);
        String signature = signatureOverride == null
                ? Base64.getEncoder().encodeToString(sign(canonical.getBytes(StandardCharsets.UTF_8)))
                : signatureOverride;
        envelope.put("Signature", signature);
        return json.writeValueAsString(envelope);
    }

    private byte[] sign(byte[] data) throws Exception
    {
        Signature signer = Signature.getInstance("SHA1withRSA");
        signer.initSign(keyPair.getPrivate());
        signer.update(data);
        return signer.sign();
    }

    private void cleanup()
    {
        Set<String> all = redis.keys(prefix + "*");
        if (all != null && !all.isEmpty())
        {
            redis.delete(all);
        }
    }
}
