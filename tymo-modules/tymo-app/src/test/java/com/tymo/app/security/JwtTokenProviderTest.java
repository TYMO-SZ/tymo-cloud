package com.tymo.app.security;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Date;
import java.util.HashMap;
import java.util.Map;
import javax.crypto.SecretKey;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import com.tymo.app.config.JwtProperties;
import com.tymo.app.domain.AuthErrorCode;
import com.tymo.app.domain.AuthException;
import com.tymo.common.core.utils.JwtUtils;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.security.Keys;

/**
 * T05 验收：JJWT HS512 签发/校验、C/B 端密钥与 aud 隔离（SC-9）、载荷无 PII。
 *
 * @author tymo
 */
class JwtTokenProviderTest
{
    private JwtProperties properties;
    private JwtTokenProvider provider;

    @BeforeEach
    void setUp()
    {
        properties = TestSecurityKeys.newProperties();
        provider = new JwtTokenProvider(properties);
    }

    @Test
    void issueAndParseRoundTripCarriesNoPii()
    {
        JwtTokenProvider.IssuedAccessToken issued = provider.issue(123456L, "9f2cabcd", "sess-uuid-001", 3L);
        assertNotNull(issued.token());
        assertNotNull(issued.jti());
        assertTrue(issued.expiresAt().isAfter(Instant.now()));

        JwtTokenProvider.AccessTokenClaims claims = provider.parse(issued.token());
        assertEquals(123456L, claims.userId());
        assertEquals("9f2cabcd", claims.userNo());
        assertEquals("sess-uuid-001", claims.sid());
        assertEquals(3L, claims.ver());
        assertEquals(issued.jti(), claims.jti());
        // JWT exp 为秒级 epoch，纳秒精度不保留
        assertEquals(issued.expiresAt().getEpochSecond(), claims.expiresAt().getEpochSecond());
        assertTrue(!issued.token().contains("alice@example.com"));
    }

    @Test
    void rejectsTokenSignedWithBEndStaticJwtUtilsSecret()
    {
        Map<String, Object> claims = validClaims();
        claims.put("iss", "tymo-app");
        claims.put("aud", "tymo-app-api");
        String bEndToken = JwtUtils.createToken(claims);
        assertThrowsAuth1016(() -> provider.parse(bEndToken));
    }

    @Test
    void rejectsTamperedAndBlankTokens()
    {
        String token = provider.issue(1L, "u-no", "sid-1", 1L).token();
        // HS512 签名最后一个 Base64URL 字符仅含 2 位有效数据，须篡改中段字符以确保解码字节变化
        int pos = token.length() - 10;
        char original = token.charAt(pos);
        String tampered = token.substring(0, pos) + (original == 'A' ? 'B' : 'A') + token.substring(pos + 1);
        assertThrowsAuth1016(() -> provider.parse(tampered));
        assertThrowsAuth1016(() -> provider.parse(null));
        assertThrowsAuth1016(() -> provider.parse("   "));
    }

    @Test
    void rejectsExpiredToken()
    {
        String expired = forgeToken(c -> {
        }, Instant.now().minusSeconds(120), Instant.now().minusSeconds(60));
        assertThrowsAuth1016(() -> provider.parse(expired));
    }

    @Test
    void rejectsBEndAudienceAndMultiAudience()
    {
        String bEndAud = forgeToken(c -> c.put("aud", "tymo-admin-api"), null, null);
        assertThrowsAuth1016(() -> provider.parse(bEndAud));

        String multiAud = forgeToken(c -> c.put("aud", java.util.List.of("tymo-app-api", "tymo-admin-api")),
                null, null);
        assertThrowsAuth1016(() -> provider.parse(multiAud));
    }

    @Test
    void rejectsWrongIssuerWrongTypAndMissingRequiredClaims()
    {
        assertThrowsAuth1016(() -> provider.parse(forgeToken(c -> c.put("iss", "tymo-admin"), null, null)));
        assertThrowsAuth1016(() -> provider.parse(forgeToken(c -> c.put("typ", "refresh"), null, null)));
        assertThrowsAuth1016(() -> provider.parse(forgeToken(c -> c.remove("jti"), null, null)));
        assertThrowsAuth1016(() -> provider.parse(forgeToken(c -> c.remove("sid"), null, null)));
        assertThrowsAuth1016(() -> provider.parse(forgeToken(c -> c.remove("exp"), null, null)));
    }

    @Test
    void rejectsMissingAudienceUserNoVerSubAndBlankClaims()
    {
        assertThrowsAuth1016(() -> provider.parse(forgeToken(c -> c.remove("aud"), null, null)));
        assertThrowsAuth1016(() -> provider.parse(forgeToken(c -> c.put("aud", java.util.List.of()), null, null)));
        assertThrowsAuth1016(() -> provider.parse(forgeToken(c -> c.remove("typ"), null, null)));
        assertThrowsAuth1016(() -> provider.parse(forgeToken(c -> c.remove("userNo"), null, null)));
        assertThrowsAuth1016(() -> provider.parse(forgeToken(c -> c.put("userNo", " "), null, null)));
        assertThrowsAuth1016(() -> provider.parse(forgeToken(c -> c.remove("ver"), null, null)));
        assertThrowsAuth1016(() -> provider.parse(forgeToken(c -> c.remove("sub"), null, null)));
        assertThrowsAuth1016(() -> provider.parse(forgeToken(c -> c.put("sub", "not-a-number"), null, null)));
        assertThrowsAuth1016(() -> provider.parse(forgeToken(c -> c.put("sid", " "), null, null)));
        assertThrowsAuth1016(() -> provider.parse(forgeToken(c -> c.put("jti", " "), null, null)));
    }

    @Test
    void issueRejectsNullAndBlankIdentityFields()
    {
        assertThrows(IllegalArgumentException.class, () -> provider.issue(null, "u-no", "sid-1", 1L));
        assertThrows(IllegalArgumentException.class, () -> provider.issue(1L, null, "sid-1", 1L));
        assertThrows(IllegalArgumentException.class, () -> provider.issue(1L, "  ", "sid-1", 1L));
        assertThrows(IllegalArgumentException.class, () -> provider.issue(1L, "u-no", null, 1L));
        assertThrows(IllegalArgumentException.class, () -> provider.issue(1L, "u-no", "  ", 1L));
    }

    @Test
    void propertiesRejectMissingOrWeakSecrets()
    {
        JwtProperties empty = new JwtProperties();
        assertThrows(IllegalStateException.class, empty::validate);

        JwtProperties shortJwt = TestSecurityKeys.newProperties();
        shortJwt.getJwt().setSecret("too-short-secret");
        assertThrows(IllegalStateException.class, shortJwt::validate);

        JwtProperties shortAes = TestSecurityKeys.newProperties();
        shortAes.getCrypto().setAesKey("YWJj");
        assertThrows(IllegalStateException.class, shortAes::validate);

        JwtProperties badBase64 = TestSecurityKeys.newProperties();
        badBase64.getCrypto().setAesKey("not-base64!!!");
        assertThrows(IllegalStateException.class, badBase64::validate);

        assertDoesNotValidate(properties);
    }

    private void assertDoesNotValidate(JwtProperties props)
    {
        props.validate();
    }

    private void assertThrowsAuth1016(Runnable action)
    {
        AuthException ex = assertThrows(AuthException.class, action::run);
        assertEquals(AuthErrorCode.AUTH_1016, ex.getErrorCode());
    }

    private Map<String, Object> validClaims()
    {
        Map<String, Object> claims = new HashMap<>();
        claims.put("sub", "123456");
        claims.put("userNo", "9f2cabcd");
        claims.put("sid", "sess-001");
        claims.put("ver", 1L);
        claims.put("typ", "access");
        claims.put("jti", "jti-001");
        return claims;
    }

    /** 用与被测 provider 相同的签名密钥伪造任意声明，用于校验边界分支。 */
    private String forgeToken(java.util.function.Consumer<Map<String, Object>> customizer,
            Instant issuedAt, Instant expiresAt)
    {
        Map<String, Object> claims = validClaims();
        claims.put("iss", "tymo-app");
        claims.put("aud", "tymo-app-api");
        Instant iat = issuedAt == null ? Instant.now() : issuedAt;
        Instant exp = expiresAt == null ? iat.plusSeconds(3600) : expiresAt;
        claims.put("iat", Date.from(iat));
        claims.put("exp", Date.from(exp));
        customizer.accept(claims);

        SecretKey key = Keys.hmacShaKeyFor(
                properties.getJwt().getSecret().getBytes(StandardCharsets.UTF_8));
        return Jwts.builder()
                .claims(claims)
                .signWith(key, Jwts.SIG.HS512)
                .compact();
    }
}
