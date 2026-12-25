package com.tymo.app.service;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.data.redis.connection.lettuce.LettuceConnectionFactory;
import org.springframework.data.redis.core.StringRedisTemplate;
import com.tymo.app.domain.AuthErrorCode;
import com.tymo.app.domain.AuthException;
import com.tymo.app.domain.LoginType;
import com.tymo.app.domain.entity.AppUser;
import com.tymo.app.dto.response.AuthTokenVO;
import com.tymo.app.dto.response.SessionVO;
import com.tymo.app.security.JwtTokenProvider;
import com.tymo.app.security.TestSecurityKeys;
import com.tymo.app.support.DeviceInfo;
import com.tymo.app.support.RedisKeyFactory;

/**
 * T06 验收：多设备独立会话、Refresh 轮换与重放隔离、单设备/全端失效（SC-4、SC-5）。
 * <p>
 * 使用本地 Redis（localhost:6379）真实执行 SET NX / INCR / TTL，
 * 每次测试使用独立随机前缀并在结束后清理，不污染 tymo:app:auth: 业务命名空间。
 *
 * @author tymo
 */
class SessionServiceTest
{
    private LettuceConnectionFactory connectionFactory;
    private StringRedisTemplate redis;
    private RedisKeyFactory keys;
    private JwtTokenProvider jwt;
    private SessionService service;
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
        jwt = new JwtTokenProvider(TestSecurityKeys.newProperties());
        service = new SessionService(redis, jwt, keys);
        cleanup();
    }

    @AfterEach
    void tearDown()
    {
        cleanup();
        connectionFactory.destroy();
    }

    @Test
    void createSessionStoresOnlyRefreshHashAndKeepsDevicesIndependent()
    {
        AppUser user = user(123456L);
        AuthTokenVO deviceA = service.createSession(user, LoginType.EMAIL,
                new DeviceInfo("iOS", "iPhone16", "1.2.0", "10.0.0.1"));
        AuthTokenVO deviceB = service.createSession(user, LoginType.GOOGLE,
                new DeviceInfo("Android", "Pixel9", "1.2.1", "10.0.0.2"));

        assertNotEquals(deviceA.sid(), deviceB.sid());
        assertNotEquals(deviceA.accessToken(), deviceB.accessToken());
        assertNotEquals(deviceA.refreshToken(), deviceB.refreshToken());

        String storedA = redis.opsForValue().get(keys.refreshToken(123456L, deviceA.sid()));
        assertNotNull(storedA);
        assertFalse(storedA.contains(deviceA.refreshToken()), "Refresh Token must be stored as SHA-256 hash");
        assertEquals(64, storedA.length());

        Set<String> sids = redis.opsForSet().members(keys.userSids(123456L));
        assertEquals(Set.of(deviceA.sid(), deviceB.sid()), sids);
        assertEquals("1", redis.opsForHash().get(keys.session(deviceA.sid()), "status"));

        assertDoesNotThrow(() -> service.assertSessionValid(jwt.parse(deviceA.accessToken())));
        assertDoesNotThrow(() -> service.assertSessionValid(jwt.parse(deviceB.accessToken())));
    }

    @Test
    void refreshRotatesTokensWithoutAffectingOtherDevice()
    {
        AppUser user = user(123456L);
        AuthTokenVO a1 = service.createSession(user, LoginType.EMAIL, DeviceInfo.empty());
        AuthTokenVO b1 = service.createSession(user, LoginType.EMAIL, DeviceInfo.empty());

        AuthTokenVO a2 = service.refresh(a1.refreshToken());
        assertNotEquals(a1.accessToken(), a2.accessToken());
        assertNotEquals(a1.refreshToken(), a2.refreshToken());
        assertEquals(a1.sid(), a2.sid());
        assertDoesNotThrow(() -> service.assertSessionValid(jwt.parse(a2.accessToken())));

        AuthTokenVO a3 = service.refresh(a2.refreshToken());
        assertEquals(a1.sid(), a3.sid());
        assertDoesNotThrow(() -> service.assertSessionValid(jwt.parse(a3.accessToken())));

        AuthTokenVO b2 = service.refresh(b1.refreshToken());
        assertNotEquals(b1.refreshToken(), b2.refreshToken());
        assertDoesNotThrow(() -> service.assertSessionValid(jwt.parse(b2.accessToken())));
    }

    @Test
    void replayOldRefreshRevokesOnlyThatDevice()
    {
        AppUser user = user(123456L);
        AuthTokenVO a1 = service.createSession(user, LoginType.EMAIL, DeviceInfo.empty());
        AuthTokenVO b1 = service.createSession(user, LoginType.EMAIL, DeviceInfo.empty());
        service.refresh(a1.refreshToken());

        AuthException ex = assertThrows(AuthException.class, () -> service.refresh(a1.refreshToken()));
        assertEquals(AuthErrorCode.AUTH_1007, ex.getErrorCode());
        assertNull(redis.opsForValue().get(keys.refreshToken(123456L, a1.sid())));
        assertFalse(redis.hasKey(keys.session(a1.sid())));
        assertEquals(Set.of(b1.sid()), redis.opsForSet().members(keys.userSids(123456L)));

        // 另一设备不受影响
        assertDoesNotThrow(() -> service.assertSessionValid(jwt.parse(b1.accessToken())));
        AuthTokenVO b2 = service.refresh(b1.refreshToken());
        assertDoesNotThrow(() -> service.assertSessionValid(jwt.parse(b2.accessToken())));
    }

    @Test
    void revokeDeviceClearsCurrentSidAndBlacklistsJtiOnly()
    {
        AppUser user = user(123456L);
        AuthTokenVO a = service.createSession(user, LoginType.EMAIL, DeviceInfo.empty());
        AuthTokenVO b = service.createSession(user, LoginType.EMAIL, DeviceInfo.empty());
        String jtiA = jwt.parse(a.accessToken()).jti();

        service.revokeDevice(123456L, a.sid(), jtiA);
        assertFalse(redis.hasKey(keys.session(a.sid())));
        assertFalse(redis.hasKey(keys.refreshToken(123456L, a.sid())));
        assertTrue(redis.hasKey(keys.blacklist(jtiA)));
        assertEquals(Set.of(b.sid()), redis.opsForSet().members(keys.userSids(123456L)));

        assertThrows(AuthException.class, () -> service.assertSessionValid(jwt.parse(a.accessToken())));
        assertDoesNotThrow(() -> service.assertSessionValid(jwt.parse(b.accessToken())));
    }

    @Test
    void revokeAllDevicesIncrementsVersionAndInvalidatesEverySession()
    {
        AppUser user = user(123456L);
        AuthTokenVO a = service.createSession(user, LoginType.EMAIL, DeviceInfo.empty());
        AuthTokenVO b = service.createSession(user, LoginType.EMAIL, DeviceInfo.empty());
        assertEquals(1L, service.getTokenVersion(123456L));

        service.revokeAllDevices(123456L);
        assertEquals(2L, service.getTokenVersion(123456L));
        assertFalse(redis.hasKey(keys.session(a.sid())));
        assertFalse(redis.hasKey(keys.session(b.sid())));
        assertFalse(redis.hasKey(keys.userSids(123456L)));

        assertAuth1016(() -> service.assertSessionValid(jwt.parse(a.accessToken())));
        assertAuth1016(() -> service.assertSessionValid(jwt.parse(b.accessToken())));
        assertAuth1006(() -> service.refresh(a.refreshToken()));

        // 改密后重新登录签发 ver=2 的令牌可正常通过
        AuthTokenVO fresh = service.createSession(user, LoginType.EMAIL, DeviceInfo.empty());
        assertDoesNotThrow(() -> service.assertSessionValid(jwt.parse(fresh.accessToken())));
    }

    @Test
    void rejectsMalformedRefreshTokenUnknownSidAndConcurrentRefresh()
    {
        assertAuth1006(() -> service.refresh(null));
        assertAuth1006(() -> service.refresh("not-a-refresh-token"));
        assertAuth1006(() -> service.refresh("rt_v1." + UUID.randomUUID() + ".abcdef"));

        AppUser user = user(123456L);
        AuthTokenVO a = service.createSession(user, LoginType.EMAIL, DeviceInfo.empty());
        redis.opsForValue().set(keys.refreshLock(a.sid()), "held", Duration.ofSeconds(30));
        AuthException locked = assertThrows(AuthException.class, () -> service.refresh(a.refreshToken()));
        assertEquals(AuthErrorCode.AUTH_1005, locked.getErrorCode());
    }

    @Test
    void createSessionToleratesMissingDeviceAndLoginType()
    {
        AppUser user = user(366649L);
        AuthTokenVO tokens = service.createSession(user, null, null);
        Map<Object, Object> session = redis.opsForHash().entries(keys.session(tokens.sid()));
        assertEquals("", session.get("loginType"));
        assertEquals("", session.get("deviceOs"));
        assertEquals("", session.get("deviceModel"));
        assertEquals("", session.get("appVersion"));
        assertEquals("", session.get("ipaddr"));
        assertDoesNotThrow(() -> service.assertSessionValid(jwt.parse(tokens.accessToken())));
    }

    @Test
    void refreshRejectsVersionMismatchMissingHashAndCorruptSession()
    {
        AppUser user = user(366650L);
        AuthTokenVO tokens = service.createSession(user, LoginType.EMAIL, DeviceInfo.empty());

        redis.opsForValue().set(keys.tokenVersion(366650L), "9");
        assertAuth1006(() -> service.refresh(tokens.refreshToken()));
        redis.opsForValue().set(keys.tokenVersion(366650L), "1");

        redis.delete(keys.refreshToken(366650L, tokens.sid()));
        assertAuth1006(() -> service.refresh(tokens.refreshToken()));

        redis.opsForHash().delete(keys.session(tokens.sid()), "uid");
        assertAuth1006(() -> service.refresh(tokens.refreshToken()));
        redis.opsForHash().put(keys.session(tokens.sid()), "uid", "not-a-number");
        assertAuth1006(() -> service.refresh(tokens.refreshToken()));
        redis.opsForHash().put(keys.session(tokens.sid()), "uid", "366650");
        redis.opsForHash().delete(keys.session(tokens.sid()), "ver");
        assertAuth1006(() -> service.refresh(tokens.refreshToken()));
    }

    @Test
    void refreshParsesSidAndRejectsMalformedShapes()
    {
        String sid = UUID.randomUUID().toString();
        assertAuth1006(() -> service.refresh("rt_v1.abc"));
        assertAuth1006(() -> service.refresh("rt_v1..abc"));
        assertAuth1006(() -> service.refresh("rt_v1." + sid + "."));
        assertAuth1006(() -> service.refresh("rt_v1.short.abcdef"));
        assertAuth1006(() -> service.refresh("rt_v1." + "x".repeat(36) + ".abcdef"));
    }

    @Test
    void revokeDeviceHandlesMissingJtiAndUnknownSessions()
    {
        service.revokeDevice(366651L, null, "jti-x");
        service.revokeDevice(366651L, "   ", "jti-x");

        AppUser user = user(366651L);
        AuthTokenVO tokens = service.createSession(user, LoginType.EMAIL, DeviceInfo.empty());
        service.revokeDevice(366651L, tokens.sid(), null);
        assertTrue(redis.hasKey(keys.blacklist(jwt.parse(tokens.accessToken()).jti())));
        assertFalse(redis.hasKey(keys.session(tokens.sid())));

        String unknownSid = UUID.randomUUID().toString();
        service.revokeDevice(366651L, unknownSid, null);
        assertFalse(redis.hasKey(keys.session(unknownSid)));

        AuthTokenVO blankJti = service.createSession(user, LoginType.EMAIL, DeviceInfo.empty());
        redis.opsForHash().put(keys.session(blankJti.sid()), "jti", " ");
        service.revokeDevice(366651L, blankJti.sid(), null);
        assertFalse(redis.hasKey(keys.session(blankJti.sid())));

        // 调用方传入空白 jti 同样回退读取会话 jti
        AuthTokenVO blankArgJti = service.createSession(user, LoginType.EMAIL, DeviceInfo.empty());
        service.revokeDevice(366651L, blankArgJti.sid(), "   ");
        assertTrue(redis.hasKey(keys.blacklist(jwt.parse(blankArgJti.accessToken()).jti())));
        assertFalse(redis.hasKey(keys.session(blankArgJti.sid())));
    }

    @Test
    void revokeAllDevicesHandlesMissingSessionsAndExistingVersionKey()
    {
        redis.opsForValue().set(keys.tokenVersion(366652L), "4", Duration.ofHours(2));
        service.revokeAllDevices(366652L);
        assertEquals(5L, service.getTokenVersion(366652L));
        assertTrue(redis.getExpire(keys.tokenVersion(366652L)) > 0);

        service.revokeAllDevices(366653L);
        assertEquals(1L, service.getTokenVersion(366653L));
        assertTrue(redis.getExpire(keys.tokenVersion(366653L)) > 0);
        assertFalse(redis.hasKey(keys.userSids(366653L)));
    }

    @Test
    void assertSessionValidRejectsUidOrVersionMismatches()
    {
        AppUser user = user(366654L);
        AuthTokenVO tokens = service.createSession(user, LoginType.EMAIL, DeviceInfo.empty());
        JwtTokenProvider.AccessTokenClaims claims = jwt.parse(tokens.accessToken());

        JwtTokenProvider.IssuedAccessToken foreign = jwt.issue(999999L, "other-user-no", tokens.sid(), 1L);
        assertAuth1016(() -> service.assertSessionValid(jwt.parse(foreign.token())));

        redis.opsForValue().set(keys.tokenVersion(366654L), "7");
        assertAuth1016(() -> service.assertSessionValid(claims));

        redis.opsForValue().set(keys.tokenVersion(366654L), "1");
        redis.opsForHash().put(keys.session(tokens.sid()), "ver", "8");
        assertAuth1016(() -> service.assertSessionValid(claims));
    }

    @Test
    void listSessionsFiltersStaleEntriesAndNormalizesOptionalFields()
    {
        assertTrue(service.listSessions(0L, null).isEmpty());
        assertTrue(service.listSessions(366655L, null).isEmpty());

        AppUser user = user(366655L);
        AuthTokenVO primary = service.createSession(user, LoginType.EMAIL,
                new DeviceInfo("IOS", "iPhone16", "1.2.0", "10.0.0.1"));

        redis.opsForSet().add(keys.userSids(366655L), "not-a-uuid");
        String missingHashSid = UUID.randomUUID().toString();
        redis.opsForSet().add(keys.userSids(366655L), missingHashSid);
        String noUidSid = UUID.randomUUID().toString();
        redis.opsForHash().putAll(keys.session(noUidSid), Map.of("deviceOs", "IOS"));
        redis.opsForSet().add(keys.userSids(366655L), noUidSid);
        String badUidSid = UUID.randomUUID().toString();
        redis.opsForHash().putAll(keys.session(badUidSid), Map.of("uid", "abc"));
        redis.opsForSet().add(keys.userSids(366655L), badUidSid);
        String blankSid = UUID.randomUUID().toString();
        redis.opsForHash().putAll(keys.session(blankSid), Map.of(
                "uid", "366655", "deviceOs", "", "lastActiveAt", "not-an-instant"));
        redis.opsForSet().add(keys.userSids(366655L), blankSid);

        List<SessionVO> sessions = service.listSessions(366655L, primary.sid());
        assertEquals(2, sessions.size());
        SessionVO primaryView = sessions.get(0);
        assertEquals(primary.sid(), primaryView.sid());
        assertTrue(primaryView.current());
        assertEquals("IOS", primaryView.deviceOs());
        SessionVO blankView = sessions.get(1);
        assertEquals(blankSid, blankView.sid());
        assertNull(blankView.deviceOs());
        assertNull(blankView.deviceModel());
        assertNull(blankView.appVersion());
        assertNull(blankView.ipaddr());
        assertNull(blankView.lastActiveAt());
        assertFalse(blankView.current());
        assertEquals(Set.of(primary.sid(), blankSid), redis.opsForSet().members(keys.userSids(366655L)));
        // 清理后再次读取：无失效项分支
        assertEquals(2, service.listSessions(366655L, primary.sid()).size());
    }

    @Test
    void kickSessionRejectsInvalidOrOrphanSessions()
    {
        assertAuth1006(() -> service.kickSession(0L, UUID.randomUUID().toString()));
        assertAuth1006(() -> service.kickSession(366656L, null));
        assertAuth1006(() -> service.kickSession(366656L, "bad"));
        assertAuth1006(() -> service.kickSession(366656L, UUID.randomUUID().toString()));

        AppUser user = user(366656L);
        AuthTokenVO tokens = service.createSession(user, LoginType.EMAIL, DeviceInfo.empty());
        redis.opsForSet().remove(keys.userSids(366656L), tokens.sid());
        assertAuth1006(() -> service.kickSession(366656L, tokens.sid()));
        assertTrue(redis.hasKey(keys.session(tokens.sid())));

        String corruptSid = UUID.randomUUID().toString();
        redis.opsForHash().putAll(keys.session(corruptSid), Map.of("uid", "oops"));
        redis.opsForSet().add(keys.userSids(366656L), corruptSid);
        assertAuth1006(() -> service.kickSession(366656L, corruptSid));

        // 归属校验通过后只清理目标设备会话
        AuthTokenVO valid = service.createSession(user, LoginType.EMAIL, DeviceInfo.empty());
        service.kickSession(366656L, valid.sid());
        assertFalse(redis.hasKey(keys.session(valid.sid())));
        assertFalse(redis.hasKey(keys.refreshToken(366656L, valid.sid())));
        assertTrue(redis.hasKey(keys.blacklist(jwt.parse(valid.accessToken()).jti())));
    }

    @Test
    void requireSessionInfoValidatesSidAndHandlesMissingTimestamps()
    {
        assertAuth1016(() -> service.requireSessionInfo(null));
        assertAuth1016(() -> service.requireSessionInfo(" "));
        assertAuth1016(() -> service.requireSessionInfo(UUID.randomUUID().toString()));

        AppUser user = user(366657L);
        AuthTokenVO tokens = service.createSession(user, LoginType.EMAIL, DeviceInfo.empty());
        SessionService.SessionInfo info = service.requireSessionInfo(tokens.sid());
        assertEquals(366657L, info.userId());
        assertEquals("EMAIL", info.loginType());

        redis.opsForHash().delete(keys.session(tokens.sid()), "createdAt");
        redis.opsForHash().put(keys.session(tokens.sid()), "lastActiveAt", "bad");
        SessionService.SessionInfo sparse = service.requireSessionInfo(tokens.sid());
        assertNull(sparse.createdAt());
        assertNull(sparse.lastActiveAt());
        assertEquals("EMAIL", sparse.loginType());
    }

    @Test
    void replayWithoutStoredJtiRevokesSessionWithoutBlacklist()
    {
        AppUser user = user(366658L);
        AuthTokenVO tokens = service.createSession(user, LoginType.EMAIL, DeviceInfo.empty());
        redis.opsForHash().delete(keys.session(tokens.sid()), "jti");
        redis.opsForValue().set(keys.refreshToken(366658L, tokens.sid()), "00".repeat(32));

        AuthException ex = assertThrows(AuthException.class, () -> service.refresh(tokens.refreshToken()));
        assertEquals(AuthErrorCode.AUTH_1007, ex.getErrorCode());
        assertFalse(redis.hasKey(keys.session(tokens.sid())));
        assertFalse(redis.hasKey(keys.refreshToken(366658L, tokens.sid())));
    }

    @Test
    void getTokenVersionRejectsCorruptStoredValue()
    {
        redis.opsForValue().set(keys.tokenVersion(366659L), "abc");
        assertAuth1006(() -> service.getTokenVersion(366659L));
    }

    private void assertAuth1006(Runnable action)
    {
        AuthException ex = assertThrows(AuthException.class, action::run);
        assertEquals(AuthErrorCode.AUTH_1006, ex.getErrorCode());
    }

    private void assertAuth1016(Runnable action)
    {
        AuthException ex = assertThrows(AuthException.class, action::run);
        assertEquals(AuthErrorCode.AUTH_1016, ex.getErrorCode());
    }

    private static AppUser user(long uid)
    {
        AppUser user = new AppUser();
        user.setUserId(uid);
        user.setUserNo("u-no-" + uid);
        user.setEmail("user" + uid + "@example.com");
        return user;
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
