package com.tymo.app.security;

import java.util.List;
import java.util.Locale;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.data.redis.core.script.DefaultRedisScript;
import org.springframework.stereotype.Component;
import com.tymo.app.domain.AuthErrorCode;
import com.tymo.app.domain.AuthException;
import com.tymo.app.support.RedisKeyFactory;
import com.tymo.app.support.VerifyCodeMailTemplate;

/**
 * C 端认证限流与密码失败锁定组件。
 * <p>
 * 所有「检查 + 计数」均通过 Redis Lua 脚本原子执行，避免并发绕过：
 * <ul>
 *   <li>发码：同邮箱 {@code scene + email} 60s 冷却、1h 最多 5 次；同 IP 1h 最多 20 次，
 *       超限统一抛 {@link AuthErrorCode#AUTH_1005}。</li>
 *   <li>密码连续失败：按规范化标识计数，达到 5 次锁定 15min，期间抛
 *       {@link AuthErrorCode#AUTH_1010}；登录成功后清零。</li>
 * </ul>
 * 阈值严格取自 SPEC 与设计文档，不属于可随意调整的参数。
 *
 * @author tymo
 */
@Component
public class RateLimiter
{
    public static final int EMAIL_COOLDOWN_SECONDS = 60;
    public static final int EMAIL_HOUR_LIMIT = 5;
    public static final int EMAIL_HOUR_WINDOW_SECONDS = 3600;
    public static final int IP_HOUR_LIMIT = 20;
    public static final int IP_HOUR_WINDOW_SECONDS = 3600;
    public static final int PASSWORD_MAX_FAILURES = 5;
    public static final int PASSWORD_LOCK_SECONDS = 900;

    private static final int QUOTA_OK = 0;
    private static final int QUOTA_COOLDOWN = 1;
    private static final int QUOTA_EMAIL_LIMIT = 2;
    private static final int QUOTA_IP_LIMIT = 3;
    private static final String DUMMY_IP_KEY_SUFFIX = "unknown";

    /**
     * KEYS[1]=冷却键, KEYS[2]=邮箱计数键, KEYS[3]=IP 计数键；
     * ARGV[1]=冷却秒数, ARGV[2]=邮箱上限, ARGV[3]=邮箱窗口秒数,
     * ARGV[4]=IP 上限（0 表示不检查）, ARGV[5]=IP 窗口秒数。
     * 返回 0=放行并已占用配额，1=冷却，2=邮箱超限，3=IP 超限。
     */
    private static final DefaultRedisScript<Long> CODE_QUOTA_SCRIPT = new DefaultRedisScript<>(
            "if redis.call('EXISTS', KEYS[1]) == 1 then return 1 end "
                    + "local ec = tonumber(redis.call('GET', KEYS[2]) or '0') "
                    + "if ec >= tonumber(ARGV[2]) then return 2 end "
                    + "local ipLimit = tonumber(ARGV[4]) "
                    + "local ic = 0 "
                    + "if ipLimit > 0 then "
                    + "  ic = tonumber(redis.call('GET', KEYS[3]) or '0') "
                    + "  if ic >= ipLimit then return 3 end "
                    + "end "
                    + "redis.call('SET', KEYS[1], '1', 'EX', tonumber(ARGV[1])) "
                    + "redis.call('INCR', KEYS[2]) "
                    + "if ec == 0 then redis.call('EXPIRE', KEYS[2], tonumber(ARGV[3])) end "
                    + "if ipLimit > 0 then "
                    + "  redis.call('INCR', KEYS[3]) "
                    + "  if ic == 0 then redis.call('EXPIRE', KEYS[3], tonumber(ARGV[5])) end "
                    + "end "
                    + "return 0",
            Long.class);

    /** KEYS[1]=失败计数键；ARGV[1]=锁定阈值, ARGV[2]=锁定时长秒数；返回当前连续失败次数。 */
    private static final DefaultRedisScript<Long> RECORD_FAILURE_SCRIPT = new DefaultRedisScript<>(
            "local n = redis.call('INCR', KEYS[1]) "
                    + "if n == 1 or n == tonumber(ARGV[1]) then "
                    + "  redis.call('EXPIRE', KEYS[1], tonumber(ARGV[2])) "
                    + "end "
                    + "return n",
            Long.class);

    private final StringRedisTemplate redis;
    private final RedisKeyFactory keys;

    public RateLimiter(StringRedisTemplate redis, RedisKeyFactory keys)
    {
        this.redis = redis;
        this.keys = keys;
    }

    /**
     * 原子校验并占用一次发码配额。必须在调用 SES 发信前执行。
     *
     * @param scene 发码场景
     * @param email 已规范化邮箱
     * @param ip    客户端 IP；为空时跳过 IP 维度限流
     * @throws AuthException AUTH-1005（冷却或频次超限）
     */
    public void assertCanSendCode(VerifyCodeMailTemplate.Scene scene, String email, String ip)
    {
        if (scene == null || email == null || email.isBlank())
        {
            throw new IllegalArgumentException("scene and email are required");
        }
        String normalized = normalize(email);
        String cleanIp = ip == null ? "" : ip.trim();
        boolean checkIp = !cleanIp.isEmpty();
        List<String> keyList = List.of(
                keys.otpCooldown(scene.name(), normalized),
                keys.otpCount(scene.name(), normalized),
                keys.otpIpCount(scene.name(), checkIp ? cleanIp : DUMMY_IP_KEY_SUFFIX));

        Long result = redis.execute(CODE_QUOTA_SCRIPT, keyList,
                String.valueOf(EMAIL_COOLDOWN_SECONDS), String.valueOf(EMAIL_HOUR_LIMIT),
                String.valueOf(EMAIL_HOUR_WINDOW_SECONDS),
                String.valueOf(checkIp ? IP_HOUR_LIMIT : 0), String.valueOf(IP_HOUR_WINDOW_SECONDS));
        int code = result == null ? QUOTA_COOLDOWN : result.intValue();
        if (code != QUOTA_OK)
        {
            throw new AuthException(AuthErrorCode.AUTH_1005);
        }
    }

    /** 锁定校验：连续失败达阈值时抛 AUTH-1010。 */
    public void assertNotLocked(String identifier)
    {
        String value = redis.opsForValue().get(keys.failCounter(normalize(identifier)));
        if (value != null)
        {
            try
            {
                if (Integer.parseInt(value) >= PASSWORD_MAX_FAILURES)
                {
                    throw new AuthException(AuthErrorCode.AUTH_1010);
                }
            }
            catch (NumberFormatException ignored)
            {
                // 异常计数键视为未锁定，避免误锁用户
            }
        }
    }

    /** 记录一次密码失败，返回当前连续失败次数；第 5 次起锁定 15 分钟。 */
    public int recordFailure(String identifier)
    {
        Long count = redis.execute(RECORD_FAILURE_SCRIPT,
                List.of(keys.failCounter(normalize(identifier))),
                String.valueOf(PASSWORD_MAX_FAILURES), String.valueOf(PASSWORD_LOCK_SECONDS));
        return count == null ? 0 : count.intValue();
    }

    /** 登录成功后清零连续失败计数。 */
    public void clearFailure(String identifier)
    {
        redis.delete(keys.failCounter(normalize(identifier)));
    }

    private static String normalize(String identifier)
    {
        return identifier.trim().toLowerCase(Locale.ROOT);
    }
}
