package com.tymo.app.support;

import java.time.Duration;
import java.util.Locale;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.stereotype.Component;
import com.tymo.app.domain.AuthErrorCode;
import com.tymo.app.domain.AuthException;

/**
 * SES 硬退信 / 投诉邮箱黑名单。
 * <p>
 * 存储于 Redis {@code tymo:app:auth:email:blk:{email}}，值记录拉黑原因（BOUNCE / COMPLAIN / MANUAL），
 * 默认保留 90 天，避免历史误判永久锁死用户；期间发码、登录统一返回 {@code AUTH-1015}。
 * 黑名单变更须配合运营申诉与人工解除入口（{@link #unblock(String)}）。
 *
 * @author tymo
 */
@Component
public class EmailBlacklist
{
    public static final Duration DEFAULT_TTL = Duration.ofDays(90);

    private final StringRedisTemplate redis;
    private final RedisKeyFactory keys;

    public EmailBlacklist(StringRedisTemplate redis, RedisKeyFactory keys)
    {
        this.redis = redis;
        this.keys = keys;
    }

    /** 拉黑邮箱并记录原因；原因仅允许安全白名单字符，长度截断。 */
    public void block(String rawEmail, String reason)
    {
        String email = normalize(rawEmail);
        String safeReason = sanitizeReason(reason);
        redis.opsForValue().set(keys.emailBlacklist(email), safeReason, DEFAULT_TTL);
    }

    public boolean isBlocked(String rawEmail)
    {
        String email = normalize(rawEmail);
        return Boolean.TRUE.equals(redis.hasKey(keys.emailBlacklist(email)));
    }

    /** 发码/登录前置校验，命中黑名单抛 AUTH-1015。 */
    public void assertNotBlocked(String rawEmail)
    {
        if (isBlocked(rawEmail))
        {
            throw new AuthException(AuthErrorCode.AUTH_1015);
        }
    }

    /** 人工申诉解除黑名单。 */
    public void unblock(String rawEmail)
    {
        redis.delete(keys.emailBlacklist(normalize(rawEmail)));
    }

    private static String normalize(String email)
    {
        if (email == null || email.isBlank())
        {
            throw new IllegalArgumentException("email is required");
        }
        return email.trim().toLowerCase(Locale.ROOT);
    }

    private static String sanitizeReason(String reason)
    {
        String value = reason == null ? "UNKNOWN" : reason.trim().toUpperCase(Locale.ROOT);
        StringBuilder safe = new StringBuilder(32);
        for (int i = 0; i < value.length() && safe.length() < 32; i++)
        {
            char c = value.charAt(i);
            if ((c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_')
            {
                safe.append(c);
            }
        }
        return safe.length() == 0 ? "UNKNOWN" : safe.toString();
    }
}
