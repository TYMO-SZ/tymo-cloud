package com.tymo.app.service;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.time.Duration;
import java.util.Set;
import org.junit.jupiter.api.Test;
import org.springframework.data.redis.core.SetOperations;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.data.redis.core.ValueOperations;
import com.tymo.app.security.JwtTokenProvider;
import com.tymo.app.security.TestSecurityKeys;
import com.tymo.app.support.RedisKeyFactory;

/**
 * T20 覆盖率边界：Redis 返回 {@code null} TTL 时的防御分支（真实 Redis 不会出现 null）。
 *
 * @author tymo
 */
class SessionServiceMockTest
{
    @Test
    @SuppressWarnings("unchecked")
    void revokeAllDevicesSetsTtlWhenGetExpireReturnsNull()
    {
        StringRedisTemplate redis = mock(StringRedisTemplate.class);
        ValueOperations<String, String> valueOps = mock(ValueOperations.class);
        SetOperations<String, String> setOps = mock(SetOperations.class);
        when(redis.opsForValue()).thenReturn(valueOps);
        when(redis.opsForSet()).thenReturn(setOps);
        when(valueOps.increment(anyString())).thenReturn(1L);
        when(redis.getExpire(anyString())).thenReturn(null);
        when(setOps.members(anyString())).thenReturn(Set.of());

        String prefix = RedisKeyFactory.DEFAULT_PREFIX + "test:" + "mock" + ":";
        RedisKeyFactory keys = new RedisKeyFactory(prefix);
        SessionService service = new SessionService(redis,
                new JwtTokenProvider(TestSecurityKeys.newProperties()), keys);

        service.revokeAllDevices(42L);

        assertEquals(prefix, keys.prefix());
        verify(redis).expire(keys.tokenVersion(42L), Duration.ofDays(30));
        verify(redis).delete(keys.userSids(42L));
    }
}
