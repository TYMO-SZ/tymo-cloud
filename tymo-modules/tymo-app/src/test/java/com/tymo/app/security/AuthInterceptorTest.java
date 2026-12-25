package com.tymo.app.security;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Instant;
import java.util.Date;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicBoolean;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.data.redis.connection.lettuce.LettuceConnectionFactory;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.web.method.HandlerMethod;
import com.tymo.app.domain.AuthErrorCode;
import com.tymo.app.domain.AuthException;
import com.tymo.app.domain.LoginType;
import com.tymo.app.domain.entity.AppUser;
import com.tymo.app.dto.response.AuthTokenVO;
import com.tymo.app.service.SessionService;
import com.tymo.app.support.DeviceInfo;
import com.tymo.app.support.RedisKeyFactory;
import com.tymo.common.core.utils.JwtUtils;

/**
 * T07 验收：鉴权顺序、黑名单/会话/版本失效、needConsent 门禁、C/B 端 aud 隔离（SC-7、SC-9）。
 * <p>
 * 复用本地 Redis（localhost:6379）与真实 JwtTokenProvider / SessionService，
 * 每次测试使用独立随机前缀并在结束后清理，不污染 tymo:app:auth: 业务命名空间。
 *
 * @author tymo
 */
class AuthInterceptorTest
{
    private static final long UID = 366648L;
    private static final String USER_NO = "b1c2d3e4f5a6478899aabbccddeeff00";

    private LettuceConnectionFactory connectionFactory;
    private StringRedisTemplate redis;
    private RedisKeyFactory keys;
    private JwtTokenProvider jwt;
    private SessionService sessions;
    private AtomicBoolean needConsent;
    private AuthInterceptor interceptor;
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
        sessions = new SessionService(redis, jwt, keys);
        needConsent = new AtomicBoolean(false);
        interceptor = new AuthInterceptor(jwt, sessions, uid -> needConsent.get());
        AuthContext.clear();
        cleanup();
    }

    @AfterEach
    void tearDown()
    {
        AuthContext.clear();
        cleanup();
        connectionFactory.destroy();
    }

    @Test
    void missingTokenOnProtectedEndpointReturnsAuth1016()
    {
        assertAuth1016(() -> preHandle("GET", "/api/v1/auth/me", null));
        assertNull(AuthContext.get());
        assertAuth1016(() -> preHandle("GET", "/api/v1/auth/me", "Basic abc"));
        assertAuth1016(() -> preHandle("GET", "/api/v1/auth/me", "Bearer "));
        assertAuth1016(() -> preHandle("GET", "/api/v1/auth/me", "Bearer a.b"));
    }

    @Test
    void bEndStaticKeyTokenIsRejected()
    {
        String bEndToken = JwtUtils.createToken(Map.of(
                "iss", "tymo-admin-api",
                "aud", "tymo-admin-api",
                "sub", String.valueOf(UID),
                "jti", UUID.randomUUID().toString(),
                "sid", UUID.randomUUID().toString(),
                "userNo", USER_NO,
                "typ", "access",
                "ver", 1,
                "exp", Date.from(Instant.now().plusSeconds(3600))));

        assertAuth1016(() -> preHandle("GET", "/api/v1/auth/me", "Bearer " + bEndToken));
        assertNull(AuthContext.get());
    }

    @Test
    void blacklistedJtiReturnsAuth1016()
    {
        AuthTokenVO tokens = newSession();
        JwtTokenProvider.AccessTokenClaims claims = jwt.parse(tokens.accessToken());
        sessions.revokeDevice(UID, tokens.sid(), claims.jti());

        assertAuth1016(() -> preHandle("GET", "/api/v1/auth/me", "Bearer " + tokens.accessToken()));
        assertNull(AuthContext.get());
    }

    @Test
    void tokenVersionMismatchReturnsAuth1016()
    {
        AuthTokenVO tokens = newSession();
        redis.opsForValue().increment(keys.tokenVersion(UID));

        assertAuth1016(() -> preHandle("GET", "/api/v1/auth/me", "Bearer " + tokens.accessToken()));
        assertNull(AuthContext.get());
    }

    @Test
    void needConsentBlocksOnlyNonExemptEndpoints()
    {
        AuthTokenVO tokens = newSession();
        String auth = "Bearer " + tokens.accessToken();
        needConsent.set(true);

        assertEquals(AuthErrorCode.AUTH_1003.getCode(),
                assertThrows(AuthException.class, () -> preHandle("GET", "/api/v1/auth/me", auth))
                        .getErrorCode().getCode());
        assertEquals(AuthErrorCode.AUTH_1003.getCode(),
                assertThrows(AuthException.class, () -> preHandle("GET", "/api/v1/auth/sessions", auth))
                        .getErrorCode().getCode());
        assertEquals(AuthErrorCode.AUTH_1003.getCode(),
                assertThrows(AuthException.class, () -> preHandle("DELETE", "/api/v1/auth/sessions/" + tokens.sid(), auth))
                        .getErrorCode().getCode());
        assertNull(AuthContext.get());

        for (String[] exempt : new String[][] {
                {"POST", "/api/v1/auth/consent"},
                {"POST", "/api/v1/auth/logout"},
                {"POST", "/api/v1/auth/account/delete"}})
        {
            assertTrue(preHandle(exempt[0], exempt[1], auth), exempt[1]);
            AuthContext.AuthenticatedUser current = AuthContext.require();
            assertEquals(UID, current.userId());
            assertEquals(USER_NO, current.userNo());
            assertEquals(tokens.sid(), current.sid());
            interceptor.afterCompletion(new MockHttpServletRequest(), new MockHttpServletResponse(), handler(), null);
            assertNull(AuthContext.get());
        }
    }

    @Test
    void publicEndpointsPassWithoutTokenAndUnknownPathFailsClosed()
    {
        assertTrue(preHandle("POST", "/api/v1/auth/login/email-code/code", null));
        assertTrue(preHandle("POST", "/api/v1/auth/login/email-code", null));
        assertTrue(preHandle("POST", "/api/v1/auth/token/refresh", null));
        assertTrue(preHandle("POST", "/api/v1/auth/oauth/google/native", null));
        assertTrue(preHandle("POST", "/api/v1/auth/oauth/apple/native", null));
        assertAuth1016(() -> preHandle("GET", "/api/v1/auth/oauth/google/native", null));
        assertAuth1016(() -> preHandle("POST", "/api/v1/auth/oauth/google/callback", null));
        assertAuth1016(() -> preHandle("POST", "/api/v1/auth/register", null));
        assertAuth1016(() -> preHandle("POST", "/api/v1/auth/register/email-code", null));
        assertAuth1016(() -> preHandle("POST", "/api/v1/auth/login/password", null));
        assertAuth1016(() -> preHandle("GET", "/api/v1/auth/unknown", null));
    }

    @Test
    void validRequestPopulatesAndClearsAuthContext()
    {
        AuthTokenVO tokens = newSession();
        assertTrue(preHandle("GET", "/api/v1/auth/me", "Bearer " + tokens.accessToken()));
        AuthContext.AuthenticatedUser current = AuthContext.require();
        assertEquals(UID, current.userId());
        assertEquals(jwt.parse(tokens.accessToken()).jti(), current.jti());
        assertEquals(1L, current.ver());

        interceptor.afterCompletion(new MockHttpServletRequest(), new MockHttpServletResponse(), handler(), null);
        assertNull(AuthContext.get());
        assertAuth1016(AuthContext::require);
    }

    @Test
    void classifyHonoursMethodAndTrailingSlash()
    {
        assertEquals(AuthInterceptor.EndpointKind.PUBLIC,
                AuthInterceptor.classify("POST", "/api/v1/auth/login/email-code/code/"));
        assertEquals(AuthInterceptor.EndpointKind.PROTECTED,
                AuthInterceptor.classify("GET", "/api/v1/auth/login/email-code/code"));
        assertEquals(AuthInterceptor.EndpointKind.PROTECTED,
                AuthInterceptor.classify("POST", "/api/v1/auth/login/password"));
        assertEquals(AuthInterceptor.EndpointKind.PROTECTED_CONSENT_EXEMPT,
                AuthInterceptor.classify("POST", "/api/v1/auth/consent"));
        assertEquals(AuthInterceptor.EndpointKind.PROTECTED,
                AuthInterceptor.classify("POST", "/api/v1/auth/anything-else"));
    }

    @Test
    void nonHandlerMethodAndMalformedRoutingInputsAreHandledDefensively()
    {
        MockHttpServletRequest request = new MockHttpServletRequest("GET", "/api/v1/auth/me");
        assertTrue(interceptor.preHandle(request, new MockHttpServletResponse(), new Object()));
        assertNull(AuthContext.get());

        assertEquals(AuthInterceptor.EndpointKind.PROTECTED, AuthInterceptor.classify(null, "/api/v1/auth/me"));
        assertEquals(AuthInterceptor.EndpointKind.PROTECTED, AuthInterceptor.classify("GET", null));
        assertEquals(AuthInterceptor.EndpointKind.PROTECTED, AuthInterceptor.classify("GET", "/"));
        assertEquals(AuthInterceptor.EndpointKind.PUBLIC, AuthInterceptor.classify("POST",
                "/api/v1/auth/oauth/google/native;jsessionid=abc/"));
        assertEquals(AuthInterceptor.EndpointKind.PROTECTED_CONSENT_EXEMPT,
                AuthInterceptor.classify("post", "/api/v1/auth/consent///"));
        assertEquals(AuthInterceptor.EndpointKind.PROTECTED, AuthInterceptor.classify("GET", "//"));
    }

    @Test
    void bearerExtractionRejectsWhitespaceAndAcceptsLowercaseScheme()
    {
        assertAuth1016(() -> preHandle("GET", "/api/v1/auth/me", "Bearer \t"));
        assertAuth1016(() -> preHandle("GET", "/api/v1/auth/me", "Bearer a b"));
        AuthTokenVO tokens = newSession();
        assertTrue(preHandle("GET", "/api/v1/auth/me", "bearer " + tokens.accessToken()));
    }

    private AuthTokenVO newSession()
    {
        AppUser user = new AppUser();
        user.setUserId(UID);
        user.setUserNo(USER_NO);
        return sessions.createSession(user, LoginType.EMAIL, DeviceInfo.empty());
    }

    private boolean preHandle(String method, String uri, String authHeader)
    {
        MockHttpServletRequest request = new MockHttpServletRequest(method, uri);
        if (authHeader != null)
        {
            request.addHeader("Authorization", authHeader);
        }
        return interceptor.preHandle(request, new MockHttpServletResponse(), handler());
    }

    private static HandlerMethod handler()
    {
        try
        {
            return new HandlerMethod(new DummyHandler(), DummyHandler.class.getMethod("handle"));
        }
        catch (NoSuchMethodException e)
        {
            throw new IllegalStateException(e);
        }
    }

    private static void assertAuth1016(Runnable action)
    {
        AuthException ex = assertThrows(AuthException.class, action::run);
        assertEquals(AuthErrorCode.AUTH_1016.getCode(), ex.getErrorCode().getCode());
    }

    private void cleanup()
    {
        var connection = redis.getConnectionFactory().getConnection();
        try
        {
            var scanOptions = org.springframework.data.redis.core.ScanOptions.scanOptions()
                    .match(prefix + "*").count(100).build();
            var cursor = connection.scan(scanOptions);
            java.util.List<byte[]> batch = new java.util.ArrayList<>();
            while (cursor.hasNext())
            {
                batch.add(cursor.next());
                if (batch.size() >= 100)
                {
                    connection.del(batch.toArray(new byte[0][]));
                    batch.clear();
                }
            }
            if (!batch.isEmpty())
            {
                connection.del(batch.toArray(new byte[0][]));
            }
        }
        finally
        {
            connection.close();
        }
        assertNotNull(prefix);
    }

    static class DummyHandler
    {
        public void handle()
        {
        }
    }
}
