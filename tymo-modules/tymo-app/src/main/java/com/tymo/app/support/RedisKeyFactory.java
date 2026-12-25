package com.tymo.app.support;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Component;

/**
 * C 端认证 Redis 键工厂。
 * <p>
 * 统一前缀 {@code tymo:app:auth:} 与 B 端 {@code tymo:admin:auth:} 完全隔离。
 * 测试可通过带参构造器传入独立前缀，避免污染开发库命名空间。
 *
 * @author tymo
 */
@Component
public class RedisKeyFactory
{
    public static final String DEFAULT_PREFIX = "tymo:app:auth:";

    private final String prefix;

    @Autowired
    public RedisKeyFactory()
    {
        this(DEFAULT_PREFIX);
    }

    public RedisKeyFactory(String prefix)
    {
        this.prefix = prefix == null || prefix.isEmpty() ? DEFAULT_PREFIX : prefix;
    }

    public String session(String sid)
    {
        return prefix + "session:" + sid;
    }

    public String refreshToken(long uid, String sid)
    {
        return prefix + "rt:" + uid + ":" + sid;
    }

    public String userSids(long uid)
    {
        return prefix + "uid:sids:" + uid;
    }

    public String blacklist(String jti)
    {
        return prefix + "blk:" + jti;
    }

    public String tokenVersion(long uid)
    {
        return prefix + "ver:" + uid;
    }

    public String refreshLock(String sid)
    {
        return prefix + "refresh:lock:" + sid;
    }

    public String otpCode(String scene, String email)
    {
        return prefix + "code:" + scene + ":" + email;
    }

    public String otpCount(String scene, String email)
    {
        return prefix + "code:cnt:" + scene + ":" + email;
    }

    public String otpCooldown(String scene, String email)
    {
        return prefix + "code:cooldown:" + scene + ":" + email;
    }

    public String otpIpCount(String scene, String ip)
    {
        return prefix + "code:cnt:ip:" + scene + ":" + ip;
    }

    public String failCounter(String identifier)
    {
        return prefix + "fail:" + identifier;
    }

    public String emailBlacklist(String email)
    {
        return prefix + "email:blk:" + email;
    }

    public String snsMessage(String messageId)
    {
        return prefix + "sns:msg:" + messageId;
    }

    public String prefix()
    {
        return prefix;
    }
}
