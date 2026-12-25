package com.tymo.app.service;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.nullable;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.util.Set;
import java.util.UUID;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.data.redis.connection.lettuce.LettuceConnectionFactory;
import org.springframework.data.redis.core.StringRedisTemplate;
import com.tymo.app.domain.AuthErrorCode;
import com.tymo.app.domain.AuthException;
import com.tymo.app.security.CryptoService;
import com.tymo.app.security.RateLimiter;
import com.tymo.app.security.TestSecurityKeys;
import com.tymo.app.support.RedisKeyFactory;
import com.tymo.app.support.SesMailSender;
import com.tymo.app.support.VerifyCodeMailTemplate;

/**
 * T09 验收：6 位验证码加盐哈希、5min TTL、一次即销毁、场景隔离与错误码统一（SC-3、SC-10）。
 * <p>
 * 使用本地 Redis 真实读写 + Mockito SES 替身，不触发真实发信；每次测试采用独立前缀并清理。
 *
 * @author tymo
 */
class EmailCodeServiceTest
{
    private static final Pattern CODE_IN_TEXT = Pattern.compile("验证码：([0-9]{6})");
    private static final VerifyCodeMailTemplate.Scene REGISTER = VerifyCodeMailTemplate.Scene.REGISTER;
    private static final VerifyCodeMailTemplate.Scene LOGIN = VerifyCodeMailTemplate.Scene.LOGIN_BY_CODE;

    private LettuceConnectionFactory connectionFactory;
    private StringRedisTemplate redis;
    private RedisKeyFactory keys;
    private SesMailSender mailSender;
    private RateLimiter rateLimiter;
    private EmailCodeService service;
    private String prefix;

    @BeforeEach
    void setUp()
    {
        prefix = RedisKeyFactory.DEFAULT_PREFIX + "test:" + UUID.randomUUID() + ":";
        connectionFactory = new LettuceConnectionFactory("127.0.0.1", 6379);
        connectionFactory.afterPropertiesSet();
        redis = new StringRedisTemplate(connectionFactory);
        redis.afterPropertiesSet();
        keys = new RedisKeyFactory(prefix);
        CryptoService crypto = new CryptoService(TestSecurityKeys.newProperties());
        mailSender = mock(SesMailSender.class);
        rateLimiter = new RateLimiter(redis, keys);
        service = new EmailCodeService(redis, keys, crypto, rateLimiter, mailSender);
        when(mailSender.send(anyString(), any(), nullable(String.class)))
                .thenReturn(new SesMailSender.SendResult("req-001", "msg-001", 1));
        cleanup();
    }

    @AfterEach
    void tearDown()
    {
        cleanup();
        connectionFactory.destroy();
    }

    @Test
    void sendStoresSaltedHashOnlyAndVerifiesOnce()
    {
        EmailCodeService.CodeSendResult result = service.sendCode(REGISTER, " User@Example.COM ", "10.0.0.1");
        assertEquals("user@example.com", result.email());
        assertEquals(REGISTER, result.scene());
        assertEquals("req-001", result.requestId());
        assertEquals("msg-001", result.messageId());

        String code = captureCode();
        String stored = redis.opsForValue().get(keys.otpCode(REGISTER.name(), "user@example.com"));
        assertNotNull(stored);
        assertFalse(stored.contains(code), "Plain code must never be stored in Redis");
        assertTrue(stored.split(":").length == 2);
        Long ttl = redis.getExpire(keys.otpCode(REGISTER.name(), "user@example.com"));
        assertTrue(ttl != null && ttl > 0 && ttl <= EmailCodeService.CODE_TTL_MINUTES * 60L);

        assertDoesNotThrow(() -> service.verifyCode(REGISTER, "user@example.com", code));
        assertFalse(redis.hasKey(keys.otpCode(REGISTER.name(), "user@example.com")));

        AuthException replay = assertThrows(AuthException.class,
                () -> service.verifyCode(REGISTER, "user@example.com", code));
        assertEquals(AuthErrorCode.AUTH_1004, replay.getErrorCode());
    }

    @Test
    void wrongCodeDestroysCodeAndReturnsAuth1004()
    {
        service.sendCode(LOGIN, "user@example.com", "10.0.0.1");
        String code = captureCode();
        String wrong = code.equals("000000") ? "999999" : "000000";

        AuthException ex = assertThrows(AuthException.class,
                () -> service.verifyCode(LOGIN, "user@example.com", wrong));
        assertEquals(AuthErrorCode.AUTH_1004, ex.getErrorCode());
        assertFalse(redis.hasKey(keys.otpCode(LOGIN.name(), "user@example.com")));

        AuthException afterWrong = assertThrows(AuthException.class,
                () -> service.verifyCode(LOGIN, "user@example.com", code));
        assertEquals(AuthErrorCode.AUTH_1004, afterWrong.getErrorCode());
    }

    @Test
    void invalidFormatAndExpiredCodeReturnAuth1004()
    {
        for (String bad : new String[] {null, "", "12345", "1234567", "abcdef"})
        {
            AuthException ex = assertThrows(AuthException.class,
                    () -> service.verifyCode(LOGIN, "user@example.com", bad));
            assertEquals(AuthErrorCode.AUTH_1004, ex.getErrorCode());
        }
        AuthException expired = assertThrows(AuthException.class,
                () -> service.verifyCode(LOGIN, "user@example.com", "123456"));
        assertEquals(AuthErrorCode.AUTH_1004, expired.getErrorCode());
    }

    @Test
    void sceneAndEmailAreIsolated()
    {
        service.sendCode(REGISTER, "user@example.com", "10.0.0.1");
        String code = captureCode();

        AuthException wrongScene = assertThrows(AuthException.class,
                () -> service.verifyCode(LOGIN, "user@example.com", code));
        assertEquals(AuthErrorCode.AUTH_1004, wrongScene.getErrorCode());
        assertDoesNotThrow(() -> service.verifyCode(REGISTER, " USER@example.com ", code));
    }

    @Test
    void rateLimitRejectedBeforeSendingMail()
    {
        service.sendCode(REGISTER, "user@example.com", "10.0.0.1");
        captureCode();

        AuthException ex = assertThrows(AuthException.class,
                () -> service.sendCode(REGISTER, "user@example.com", "10.0.0.1"));
        assertEquals(AuthErrorCode.AUTH_1005, ex.getErrorCode());
        verify(mailSender, times(1)).send(anyString(), any(), nullable(String.class));
    }

    @Test
    void mailFailureDoesNotStoreCodeAndMapsToAuth1017()
    {
        when(mailSender.send(anyString(), any(), nullable(String.class)))
                .thenThrow(new AuthException(AuthErrorCode.AUTH_1017));
        AuthException ex = assertThrows(AuthException.class,
                () -> service.sendCode(REGISTER, "user@example.com", "10.0.0.1"));
        assertEquals(AuthErrorCode.AUTH_1017, ex.getErrorCode());
        assertFalse(redis.hasKey(keys.otpCode(REGISTER.name(), "user@example.com")));

        doThrow(new IllegalStateException("SES client disabled"))
                .when(mailSender).send(anyString(), any(), nullable(String.class));
        AuthException disabled = assertThrows(AuthException.class,
                () -> service.sendCode(REGISTER, "other@example.com", "10.0.0.1"));
        assertEquals(AuthErrorCode.AUTH_1017, disabled.getErrorCode());
        assertFalse(redis.hasKey(keys.otpCode(REGISTER.name(), "other@example.com")));
    }

    private String captureCode()
    {
        ArgumentCaptor<VerifyCodeMailTemplate.MailContent> captor =
                ArgumentCaptor.forClass(VerifyCodeMailTemplate.MailContent.class);
        verify(mailSender, org.mockito.Mockito.atLeastOnce())
                .send(anyString(), captor.capture(), nullable(String.class));
        Matcher matcher = CODE_IN_TEXT.matcher(captor.getValue().textBody());
        assertTrue(matcher.find(), "Mail text must contain a 6-digit code");
        String code = matcher.group(1);
        assertTrue(captor.getValue().htmlBody().contains(code));
        return code;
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
