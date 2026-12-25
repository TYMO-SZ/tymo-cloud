package com.tymo.app.service;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.regex.Pattern;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.stereotype.Service;
import com.tymo.app.domain.AuthErrorCode;
import com.tymo.app.domain.AuthException;
import com.tymo.app.domain.LoginType;
import com.tymo.app.domain.entity.AppUser;
import com.tymo.app.dto.response.AuthTokenVO;
import com.tymo.app.dto.response.SessionVO;
import com.tymo.app.security.JwtTokenProvider;
import com.tymo.app.support.DeviceInfo;
import com.tymo.app.support.RedisKeyFactory;

/**
 * C 端多设备会话与 Refresh Token 轮换。
 * <p>
 * 策略要点：
 * <ul>
 *   <li>每设备独立 {@code sid}，多设备并存；登出/踢出仅清理当前 {@code sid}。</li>
 *   <li>Refresh Token 为 {@code rt_v1.{sid}.{256bit random}} 形式的不透明串，
 *       {@code sid} 仅用于服务端定位 Redis 键，真实校验以 {@code rt:{uid}:{sid}} 中
 *       存储的 SHA-256 哈希为准，客户端无法伪造。</li>
 *   <li>刷新使用 {@code SET NX} 单设备锁，轮换后旧 Refresh Token 哈希不匹配即按重放处理，
 *       仅吊销当前设备并返回 {@code AUTH-1007}，不影响其他设备。</li>
 *   <li>改密/注销时 {@code INCR ver:{uid}} 并清空该用户全部会话，全端 Access Token 失效。</li>
 * </ul>
 *
 * @author tymo
 */
@Service
public class SessionService
{
    private static final Duration SESSION_TTL = Duration.ofDays(30);
    private static final Duration REFRESH_LOCK_TTL = Duration.ofSeconds(10);
    private static final String REFRESH_PREFIX = "rt_v1.";
    private static final int REFRESH_RANDOM_BYTES = 32;
    private static final long DEFAULT_TOKEN_VERSION = 1L;
    private static final Pattern UUID_PATTERN =
            Pattern.compile("^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$");

    private static final String H_UID = "uid";
    private static final String H_USER_NO = "userNo";
    private static final String H_LOGIN_TYPE = "loginType";
    private static final String H_DEVICE_OS = "deviceOs";
    private static final String H_DEVICE_MODEL = "deviceModel";
    private static final String H_APP_VERSION = "appVersion";
    private static final String H_IPADDR = "ipaddr";
    private static final String H_VER = "ver";
    private static final String H_STATUS = "status";
    private static final String H_CREATED_AT = "createdAt";
    private static final String H_LAST_ACTIVE_AT = "lastActiveAt";
    private static final String H_JTI = "jti";

    private final StringRedisTemplate redis;
    private final JwtTokenProvider jwtTokenProvider;
    private final RedisKeyFactory keys;
    private final SecureRandom secureRandom = new SecureRandom();

    public SessionService(StringRedisTemplate redis, JwtTokenProvider jwtTokenProvider, RedisKeyFactory keys)
    {
        this.redis = redis;
        this.jwtTokenProvider = jwtTokenProvider;
        this.keys = keys;
    }

    /** 登录成功后创建一台设备的会话并签发令牌对。 */
    public AuthTokenVO createSession(AppUser user, LoginType loginType, DeviceInfo device)
    {
        long uid = user.getUserId();
        String sid = UUID.randomUUID().toString();
        long ver = getTokenVersion(uid);
        // 显式落盘版本键，确保首次 revokeAllDevices 的 INCR 从 1→2 真正作废旧令牌
        redis.opsForValue().setIfAbsent(keys.tokenVersion(uid), String.valueOf(ver), SESSION_TTL);
        String refreshToken = generateRefreshToken(sid);
        JwtTokenProvider.IssuedAccessToken issued = jwtTokenProvider.issue(uid, user.getUserNo(), sid, ver);
        Instant now = Instant.now();
        DeviceInfo safeDevice = device == null ? DeviceInfo.empty() : device;

        Map<String, String> session = new HashMap<>();
        session.put(H_UID, String.valueOf(uid));
        session.put(H_USER_NO, safe(user.getUserNo()));
        session.put(H_LOGIN_TYPE, loginType == null ? "" : loginType.name());
        session.put(H_DEVICE_OS, safe(safeDevice.deviceOs()));
        session.put(H_DEVICE_MODEL, safe(safeDevice.deviceModel()));
        session.put(H_APP_VERSION, safe(safeDevice.appVersion()));
        session.put(H_IPADDR, safe(safeDevice.ipaddr()));
        session.put(H_VER, String.valueOf(ver));
        session.put(H_STATUS, "1");
        session.put(H_CREATED_AT, now.toString());
        session.put(H_LAST_ACTIVE_AT, now.toString());
        session.put(H_JTI, issued.jti());

        redis.opsForHash().putAll(keys.session(sid), session);
        redis.expire(keys.session(sid), SESSION_TTL);
        redis.opsForValue().set(keys.refreshToken(uid, sid), sha256Hex(refreshToken), SESSION_TTL);
        redis.opsForSet().add(keys.userSids(uid), sid);
        redis.expire(keys.userSids(uid), SESSION_TTL);

        return new AuthTokenVO(issued.token(), refreshToken, jwtTokenProvider.getAccessTtlSeconds(), sid);
    }

    /** Refresh Token 轮换；重放仅吊销当前设备并返回 AUTH-1007。 */
    public AuthTokenVO refresh(String refreshToken)
    {
        String sid = parseSid(refreshToken);
        String lockKey = keys.refreshLock(sid);
        String lockValue = UUID.randomUUID().toString();
        Boolean acquired = redis.opsForValue().setIfAbsent(lockKey, lockValue, REFRESH_LOCK_TTL);
        if (!Boolean.TRUE.equals(acquired))
        {
            throw new AuthException(AuthErrorCode.AUTH_1005);
        }
        try
        {
            Map<Object, Object> session = redis.opsForHash().entries(keys.session(sid));
            if (session.isEmpty())
            {
                throw new AuthException(AuthErrorCode.AUTH_1006);
            }
            long uid = parseLong(session.get(H_UID));
            long ver = parseLong(session.get(H_VER));
            if (getTokenVersion(uid) != ver)
            {
                throw new AuthException(AuthErrorCode.AUTH_1006);
            }
            String storedHash = redis.opsForValue().get(keys.refreshToken(uid, sid));
            if (storedHash == null)
            {
                throw new AuthException(AuthErrorCode.AUTH_1006);
            }
            if (!MessageDigest.isEqual(
                    sha256Hex(refreshToken).getBytes(StandardCharsets.UTF_8),
                    storedHash.getBytes(StandardCharsets.UTF_8)))
            {
                // 旧 Refresh Token 重放或伪造：只吊销当前 sid，不影响其他设备
                revokeInternal(uid, sid, str(session.get(H_JTI)));
                throw new AuthException(AuthErrorCode.AUTH_1007);
            }

            long currentVer = getTokenVersion(uid);
            String newRefreshToken = generateRefreshToken(sid);
            JwtTokenProvider.IssuedAccessToken issued =
                    jwtTokenProvider.issue(uid, str(session.get(H_USER_NO)), sid, currentVer);

            redis.opsForValue().set(keys.refreshToken(uid, sid), sha256Hex(newRefreshToken), SESSION_TTL);
            redis.opsForHash().put(keys.session(sid), H_JTI, issued.jti());
            redis.opsForHash().put(keys.session(sid), H_VER, String.valueOf(currentVer));
            redis.opsForHash().put(keys.session(sid), H_LAST_ACTIVE_AT, Instant.now().toString());
            redis.expire(keys.session(sid), SESSION_TTL);
            redis.opsForSet().add(keys.userSids(uid), sid);
            redis.expire(keys.userSids(uid), SESSION_TTL);
            return new AuthTokenVO(issued.token(), newRefreshToken, jwtTokenProvider.getAccessTtlSeconds(), sid);
        }
        finally
        {
            unlock(lockKey, lockValue);
        }
    }

    /** 单设备登出或踢出指定设备：只清理当前 sid，可选择性把当前 jti 写入黑名单。 */
    public void revokeDevice(long uid, String sid, String accessJti)
    {
        if (sid == null || sid.isBlank())
        {
            return;
        }
        String jti = accessJti;
        if (jti == null || jti.isBlank())
        {
            Object stored = redis.opsForHash().get(keys.session(sid), H_JTI);
            jti = stored == null ? null : stored.toString();
        }
        revokeInternal(uid, sid, jti);
    }

    /** 改密 / 注销：递增令牌版本并清理该用户全部设备会话。 */
    public void revokeAllDevices(long uid)
    {
        String verKey = keys.tokenVersion(uid);
        Long version = redis.opsForValue().increment(verKey);
        Long ttl = redis.getExpire(verKey);
        if (ttl == null || ttl < 0)
        {
            redis.expire(verKey, SESSION_TTL);
        }
        Set<String> sids = redis.opsForSet().members(keys.userSids(uid));
        if (!sids.isEmpty())
        {
            List<String> toDelete = new ArrayList<>(sids.size() * 2 + 1);
            for (String sid : sids)
            {
                toDelete.add(keys.session(sid));
                toDelete.add(keys.refreshToken(uid, sid));
            }
            toDelete.add(keys.userSids(uid));
            redis.delete(toDelete);
        }
        else
        {
            redis.delete(keys.userSids(uid));
        }
    }

    /** 供鉴权拦截器校验会话存在与版本一致。 */
    public void assertSessionValid(JwtTokenProvider.AccessTokenClaims claims)
    {
        if (redis.hasKey(keys.blacklist(claims.jti())))
        {
            throw new AuthException(AuthErrorCode.AUTH_1016);
        }
        Map<Object, Object> session = redis.opsForHash().entries(keys.session(claims.sid()));
        if (session.isEmpty())
        {
            throw new AuthException(AuthErrorCode.AUTH_1016);
        }
        long uid = parseLong(session.get(H_UID));
        if (uid != claims.userId() || getTokenVersion(uid) != claims.ver()
                || parseLong(session.get(H_VER)) != claims.ver())
        {
            throw new AuthException(AuthErrorCode.AUTH_1016);
        }
    }

    /**
     * 在线设备列表：从 {@code uid:sids:{uid}} 读取全部设备 {@code sid} 并批量读取 {@code session:{sid}}。
     * <p>
     * 仅返回归属当前 {@code uid} 且会话哈希存在的设备；集合中失效/串号的 {@code sid}
     * 会从集合中被清理（不触碰他人会话）。按最近活跃时间倒序，{@code current} 标记当前请求设备。
     */
    public List<SessionVO> listSessions(long uid, String currentSid)
    {
        if (uid <= 0)
        {
            return List.of();
        }
        Set<String> sids = redis.opsForSet().members(keys.userSids(uid));
        if (sids.isEmpty())
        {
            return List.of();
        }
        List<SessionVO> sessions = new ArrayList<>(sids.size());
        List<String> staleSids = new ArrayList<>();
        for (String sid : sids)
        {
            if (!isUuid(sid))
            {
                staleSids.add(sid);
                continue;
            }
            Map<Object, Object> session = redis.opsForHash().entries(keys.session(sid));
            if (session.isEmpty() || !isOwnedBy(session, uid))
            {
                staleSids.add(sid);
                continue;
            }
            sessions.add(new SessionVO(sid,
                    nullIfBlank(str(session.get(H_DEVICE_OS))),
                    nullIfBlank(str(session.get(H_DEVICE_MODEL))),
                    nullIfBlank(str(session.get(H_APP_VERSION))),
                    nullIfBlank(str(session.get(H_IPADDR))),
                    parseInstant(session.get(H_LAST_ACTIVE_AT)),
                    sid.equals(currentSid)));
        }
        if (!staleSids.isEmpty())
        {
            redis.opsForSet().remove(keys.userSids(uid), staleSids.toArray());
        }
        sessions.sort(Comparator
                .comparing(SessionVO::lastActiveAt, Comparator.nullsLast(Comparator.reverseOrder()))
                .thenComparing(SessionVO::sid));
        return sessions;
    }

    /**
     * 踢出指定设备：校验 {@code sid} 归属当前 {@code uid}（集合成员 + 会话哈希 uid 一致）后，
     * 仅清理该设备会话与 Refresh Token，并把该设备存储的访问令牌 {@code jti} 写入 {@code blk:{jti}}。
     * <p>
     * 归属不符、格式非法或会话不存在统一抛 {@code AUTH-1006}，不泄露目标是否存在。
     */
    public void kickSession(long uid, String sid)
    {
        if (uid <= 0 || !isUuid(sid))
        {
            throw new AuthException(AuthErrorCode.AUTH_1006);
        }
        Map<Object, Object> session = redis.opsForHash().entries(keys.session(sid));
        if (session.isEmpty() || !isOwnedBy(session, uid)
                || !Boolean.TRUE.equals(redis.opsForSet().isMember(keys.userSids(uid), sid)))
        {
            throw new AuthException(AuthErrorCode.AUTH_1006);
        }
        revokeInternal(uid, sid, str(session.get(H_JTI)));
    }

    public long getTokenVersion(long uid)
    {
        String raw = redis.opsForValue().get(keys.tokenVersion(uid));
        return raw == null ? DEFAULT_TOKEN_VERSION : parseLong(raw);
    }

    /**
     * 读取会话元信息（供账号注销校验「近 5 分钟内 OAuth 重新授权」）；会话不存在抛 AUTH-1016。
     */
    public SessionInfo requireSessionInfo(String sid)
    {
        if (sid == null || sid.isBlank())
        {
            throw new AuthException(AuthErrorCode.AUTH_1016);
        }
        Map<Object, Object> session = redis.opsForHash().entries(keys.session(sid));
        if (session.isEmpty())
        {
            throw new AuthException(AuthErrorCode.AUTH_1016);
        }
        return new SessionInfo(parseLong(session.get(H_UID)), str(session.get(H_LOGIN_TYPE)),
                parseInstant(session.get(H_CREATED_AT)), parseInstant(session.get(H_LAST_ACTIVE_AT)));
    }

    /** 会话元信息（loginType 为 LOGIN 时记录的动作/渠道，createdAt 为该设备本次认证时间）。 */
    public record SessionInfo(long userId, String loginType, Instant createdAt, Instant lastActiveAt)
    {
    }

    private static Instant parseInstant(Object value)
    {
        if (value == null)
        {
            return null;
        }
        try
        {
            return Instant.parse(value.toString());
        }
        catch (RuntimeException ex)
        {
            return null;
        }
    }

    private static boolean isOwnedBy(Map<Object, Object> session, long uid)
    {
        Object raw = session.get(H_UID);
        if (raw == null)
        {
            return false;
        }
        try
        {
            return Long.parseLong(raw.toString()) == uid;
        }
        catch (NumberFormatException ex)
        {
            return false;
        }
    }

    private static boolean isUuid(String value)
    {
        return value != null && UUID_PATTERN.matcher(value).matches();
    }

    private static String nullIfBlank(String value)
    {
        // 入参统一来自 str(...)，不会为 null
        return value.isBlank() ? null : value;
    }

    private void revokeInternal(long uid, String sid, String jti)
    {
        if (jti != null && !jti.isBlank())
        {
            redis.opsForValue().set(keys.blacklist(jti), "1", Duration.ofSeconds(jwtTokenProvider.getAccessTtlSeconds()));
        }
        redis.delete(List.of(keys.session(sid), keys.refreshToken(uid, sid)));
        redis.opsForSet().remove(keys.userSids(uid), sid);
    }

    private void unlock(String lockKey, String lockValue)
    {
        redis.compareAndDelete(lockKey, lockValue);
    }

    private String generateRefreshToken(String sid)
    {
        byte[] random = new byte[REFRESH_RANDOM_BYTES];
        secureRandom.nextBytes(random);
        return REFRESH_PREFIX + sid + "." + Base64.getUrlEncoder().withoutPadding().encodeToString(random);
    }

    private String parseSid(String refreshToken)
    {
        if (refreshToken == null || !refreshToken.startsWith(REFRESH_PREFIX))
        {
            throw new AuthException(AuthErrorCode.AUTH_1006);
        }
        int dot = refreshToken.indexOf('.', REFRESH_PREFIX.length());
        if (dot < 0 || dot == REFRESH_PREFIX.length() || dot + 1 >= refreshToken.length())
        {
            throw new AuthException(AuthErrorCode.AUTH_1006);
        }
        String sid = refreshToken.substring(REFRESH_PREFIX.length(), dot);
        if (sid.length() != 36)
        {
            throw new AuthException(AuthErrorCode.AUTH_1006);
        }
        return sid;
    }

    private static String sha256Hex(String value)
    {
        try
        {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256")
                    .digest(value.getBytes(StandardCharsets.UTF_8)));
        }
        catch (Exception e)
        {
            throw new IllegalStateException("SHA-256 not available", e);
        }
    }

    private static long parseLong(Object value)
    {
        if (value == null)
        {
            throw new AuthException(AuthErrorCode.AUTH_1006);
        }
        try
        {
            return Long.parseLong(value.toString());
        }
        catch (NumberFormatException e)
        {
            throw new AuthException(AuthErrorCode.AUTH_1006);
        }
    }

    private static String str(Object value)
    {
        return value == null ? "" : value.toString();
    }

    private static String safe(String value)
    {
        return value == null ? "" : value;
    }
}
