package com.tymo.app.security;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.Set;
import java.util.UUID;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.data.redis.connection.lettuce.LettuceConnectionFactory;
import org.springframework.data.redis.core.StringRedisTemplate;
import com.tymo.app.domain.AuthErrorCode;
import com.tymo.app.domain.AuthException;
import com.tymo.app.support.RedisKeyFactory;
import com.tymo.app.support.VerifyCodeMailTemplate;

/**
 * T09 验收：发码冷却/频次、IP 限流、密码连续失败锁定与清零（SC-10）。
 * <p>
 * 使用本地 Redis 真实执行 Lua 原子脚本；每次测试采用独立前缀并在结束后清理，
 * 不污染 {@code tymo:app:auth:} 业务命名空间。测试中直接删除冷却键以模拟时间流逝，
 * 避免依赖真实 sleep。
 *
 * @author tymo
 */
class RateLimiterTest
{
    private static final VerifyCodeMailTemplate.Scene SCENE = VerifyCodeMailTemplate.Scene.REGISTER;

    private LettuceConnectionFactory connectionFactory;
    private StringRedisTemplate redis;
    private RedisKeyFactory keys;
    private RateLimiter limiter;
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
        limiter = new RateLimiter(redis, keys);
        cleanup();
    }

    @AfterEach
    void tearDown()
    {
        cleanup();
        connectionFactory.destroy();
    }

    @Test
    void cooldownBlocksSameEmailFor60SecondsAndIsolatesScene()
    {
        assertDoesNotThrow(() -> limiter.assertCanSendCode(SCENE, "user@example.com", "10.0.0.1"));
        assertAuth1005(() -> limiter.assertCanSendCode(SCENE, "USER@Example.COM ", "10.0.0.2"));

        Long cooldownTtl = redis.getExpire(keys.otpCooldown(SCENE.name(), "user@example.com"));
        assertTrue(cooldownTtl != null && cooldownTtl > 0 && cooldownTtl <= RateLimiter.EMAIL_COOLDOWN_SECONDS);

        // 场景隔离、邮箱隔离
        assertDoesNotThrow(() -> limiter.assertCanSendCode(
                VerifyCodeMailTemplate.Scene.LOGIN_BY_CODE, "user@example.com", "10.0.0.1"));
        assertDoesNotThrow(() -> limiter.assertCanSendCode(SCENE, "other@example.com", "10.0.0.1"));
    }

    @Test
    void emailHourLimitBlocksAfterFiveCodes()
    {
        for (int i = 1; i <= RateLimiter.EMAIL_HOUR_LIMIT; i++)
        {
            String ip = "10.0.0." + i;
            assertDoesNotThrow(() -> limiter.assertCanSendCode(SCENE, "user@example.com", ip));
            // 模拟 60s 冷却结束，保留 1h 计数
            redis.delete(keys.otpCooldown(SCENE.name(), "user@example.com"));
        }
        String countKey = keys.otpCount(SCENE.name(), "user@example.com");
        assertEquals("5", redis.opsForValue().get(countKey));
        Long ttl = redis.getExpire(countKey);
        assertTrue(ttl != null && ttl > 0 && ttl <= RateLimiter.EMAIL_HOUR_WINDOW_SECONDS);

        assertAuth1005(() -> limiter.assertCanSendCode(SCENE, "user@example.com", "10.0.0.99"));
    }

    @Test
    void ipHourLimitBlocksAfterTwentyCodesAndIsolatesOtherIp()
    {
        for (int i = 1; i <= RateLimiter.IP_HOUR_LIMIT; i++)
        {
            String email = "user" + i + "@example.com";
            assertDoesNotThrow(() -> limiter.assertCanSendCode(SCENE, email, "203.0.113.9"));
            redis.delete(keys.otpCooldown(SCENE.name(), email));
        }
        assertEquals("20", redis.opsForValue().get(keys.otpIpCount(SCENE.name(), "203.0.113.9")));
        assertAuth1005(() -> limiter.assertCanSendCode(SCENE, "extra@example.com", "203.0.113.9"));
        assertDoesNotThrow(() -> limiter.assertCanSendCode(SCENE, "extra@example.com", "203.0.113.10"));
    }

    @Test
    void blankIpSkipsIpQuota()
    {
        for (int i = 1; i <= 10; i++)
        {
            String email = "anon" + i + "@example.com";
            assertDoesNotThrow(() -> limiter.assertCanSendCode(SCENE, email, "  "));
            redis.delete(keys.otpCooldown(SCENE.name(), email));
        }
        assertFalse(redis.hasKey(keys.otpIpCount(SCENE.name(), "unknown")));
    }

    @Test
    void passwordFailuresLockAfterFiveAndClearResets()
    {
        String identifier = "User@Example.COM";
        assertDoesNotThrow(() -> limiter.assertNotLocked(identifier));
        for (int i = 1; i <= RateLimiter.PASSWORD_MAX_FAILURES; i++)
        {
            assertEquals(i, limiter.recordFailure(identifier));
            if (i < RateLimiter.PASSWORD_MAX_FAILURES)
            {
                assertDoesNotThrow(() -> limiter.assertNotLocked(identifier));
            }
        }
        String counterKey = keys.failCounter("user@example.com");
        Long ttl = redis.getExpire(counterKey);
        assertTrue(ttl != null && ttl > 0 && ttl <= RateLimiter.PASSWORD_LOCK_SECONDS);

        AuthException locked = assertThrows(AuthException.class, () -> limiter.assertNotLocked("user@example.com"));
        assertEquals(AuthErrorCode.AUTH_1010, locked.getErrorCode());

        limiter.clearFailure(identifier);
        assertFalse(redis.hasKey(counterKey));
        assertDoesNotThrow(() -> limiter.assertNotLocked(identifier));
    }

    @Test
    void corruptedCounterDoesNotLockUser()
    {
        String key = keys.failCounter("user@example.com");
        redis.opsForValue().set(key, "not-a-number");
        assertDoesNotThrow(() -> limiter.assertNotLocked("user@example.com"));
        Set<String> all = redis.keys(prefix + "*");
        assertTrue(all != null && all.contains(key));
    }

    private void assertAuth1005(Runnable action)
    {
        AuthException ex = assertThrows(AuthException.class, action::run);
        assertEquals(AuthErrorCode.AUTH_1005, ex.getErrorCode());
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
