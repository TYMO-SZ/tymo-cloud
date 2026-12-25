package com.tymo.app.security;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Date;
import java.util.HashMap;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import javax.crypto.SecretKey;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;
import com.tymo.app.config.JwtProperties;
import com.tymo.app.domain.AuthErrorCode;
import com.tymo.app.domain.AuthException;
import io.jsonwebtoken.Claims;
import io.jsonwebtoken.JwtException;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.security.Keys;

/**
 * C 端 Access Token 签发与校验（JJWT 0.13.0 / HS512）。
 * <p>
 * 复用 {@code tymo-common-core} 的 JJWT 依赖，但使用 C 端独立密钥 {@code AUTH_JWT_SECRET}，
 * 与 B 端 {@code JwtUtils} 的静态 {@code TokenConstants.SECRET} 完全隔离，
 * 保证 B 端令牌无法在 C 端验签通过（SC-9）。
 * <p>
 * 载荷仅含业务标识，不携带邮箱、密码、验证码等 PII。
 *
 * @author tymo
 */
@Component
public class JwtTokenProvider
{
    private static final Logger log = LoggerFactory.getLogger(JwtTokenProvider.class);

    private static final String CLAIM_USER_NO = "userNo";
    private static final String CLAIM_SID = "sid";
    private static final String CLAIM_VER = "ver";
    private static final String CLAIM_TYP = "typ";
    private static final String TYP_ACCESS = "access";

    private final JwtProperties.Jwt config;
    private final SecretKey signingKey;

    public JwtTokenProvider(JwtProperties properties)
    {
        properties.getJwt().validate();
        this.config = properties.getJwt();
        this.signingKey = Keys.hmacShaKeyFor(config.getSecret().getBytes(StandardCharsets.UTF_8));
    }

    /**
     * 签发 Access Token，自动生成 jti 与过期时间。
     */
    public IssuedAccessToken issue(Long userId, String userNo, String sid, long ver)
    {
        if (userId == null || isBlank(userNo) || isBlank(sid))
        {
            throw new IllegalArgumentException("userId / userNo / sid must not be blank");
        }
        Instant now = Instant.now();
        Instant expiresAt = now.plusSeconds(config.getAccessTtlSeconds());
        String jti = UUID.randomUUID().toString();

        Map<String, Object> extra = new HashMap<>();
        extra.put(CLAIM_USER_NO, userNo);
        extra.put(CLAIM_SID, sid);
        extra.put(CLAIM_VER, ver);
        extra.put(CLAIM_TYP, TYP_ACCESS);

        String token = Jwts.builder()
                .claims(extra)
                .subject(String.valueOf(userId))
                .issuer(config.getIssuer())
                .audience().add(config.getAudience()).and()
                .id(jti)
                .issuedAt(Date.from(now))
                .expiration(Date.from(expiresAt))
                .signWith(signingKey, Jwts.SIG.HS512)
                .compact();
        return new IssuedAccessToken(token, jti, expiresAt);
    }

    /**
     * 校验并解析 Access Token；任何签名/过期/签发者/受众/载荷异常均转 {@code AUTH-1016}。
     */
    public AccessTokenClaims parse(String token)
    {
        if (isBlank(token))
        {
            throw new AuthException(AuthErrorCode.AUTH_1016);
        }
        try
        {
            Claims claims = Jwts.parser()
                    .verifyWith(signingKey)
                    .requireIssuer(config.getIssuer())
                    .requireAudience(config.getAudience())
                    .clockSkewSeconds(config.getClockSkewSeconds())
                    .build()
                    .parseSignedClaims(token)
                    .getPayload();

            // requireIssuer/requireAudience 已校验受众；再要求 aud 严格等于 C 端唯一受众，防止多受众令牌跨端混用
            Set<String> audiences = Optional.ofNullable(claims.getAudience()).orElse(Set.of());
            if (!audiences.equals(Set.of(config.getAudience())))
            {
                throw new AuthException(AuthErrorCode.AUTH_1016);
            }
            if (!TYP_ACCESS.equals(claims.get(CLAIM_TYP, String.class)))
            {
                throw new AuthException(AuthErrorCode.AUTH_1016);
            }
            String jti = claims.getId();
            String sid = claims.get(CLAIM_SID, String.class);
            String userNo = claims.get(CLAIM_USER_NO, String.class);
            Number ver = claims.get(CLAIM_VER, Number.class);
            Date expiration = claims.getExpiration();
            if (isBlank(jti) || isBlank(sid) || isBlank(userNo) || ver == null || expiration == null)
            {
                throw new AuthException(AuthErrorCode.AUTH_1016);
            }
            Long userId = Long.valueOf(claims.getSubject());
            return new AccessTokenClaims(userId, userNo, sid, ver.longValue(), jti, expiration.toInstant());
        }
        catch (JwtException | IllegalArgumentException e)
        {
            // 只记异常类型，严禁输出 token 或载荷内容
            log.debug("Rejected access token: {}", e.getClass().getSimpleName());
            throw new AuthException(AuthErrorCode.AUTH_1016);
        }
    }

    public long getAccessTtlSeconds()
    {
        return config.getAccessTtlSeconds();
    }

    public String getAudience()
    {
        return config.getAudience();
    }

    public String getIssuer()
    {
        return config.getIssuer();
    }

    private static boolean isBlank(String value)
    {
        return value == null || value.trim().isEmpty();
    }

    /** 签发结果，jti 供后续黑名单 blk:{jti} 使用。 */
    public record IssuedAccessToken(String token, String jti, Instant expiresAt)
    {
    }

    /** 校验后的 Access Token 载荷，供鉴权拦截器与会话校验使用。 */
    public record AccessTokenClaims(Long userId, String userNo, String sid, long ver, String jti, Instant expiresAt)
    {
    }
}
