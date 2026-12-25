package com.tymo.app.config;

import java.nio.charset.StandardCharsets;
import java.util.Base64;
import jakarta.annotation.PostConstruct;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.stereotype.Component;

/**
 * C 端认证安全参数。
 * <p>
 * 密钥不设默认值，全部由环境变量注入（见 bootstrap.yml 的 {@code ${AUTH_JWT_SECRET:}} 与
 * {@code ${AUTH_CRYPTO_AES_KEY:}}），缺失或强度不足时启动即失败，避免弱密钥上线。
 * <ul>
 *   <li>{@code AUTH_JWT_SECRET}：HS512 签名密钥，UTF-8 字节 ≥ 64；独立于 B 端
 *       {@code TokenConstants.SECRET}，保证 C/B 端令牌不可互认。</li>
 *   <li>{@code AUTH_CRYPTO_AES_KEY}：AES-256-GCM 密钥，Base64 编码后解码须为 32 字节。</li>
 * </ul>
 *
 * @author tymo
 */
@Component
@ConfigurationProperties(prefix = "tymo.app.auth")
public class JwtProperties
{
    private Jwt jwt = new Jwt();
    private Crypto crypto = new Crypto();

    @PostConstruct
    public void validate()
    {
        jwt.validate();
        crypto.validate();
    }

    public Jwt getJwt()
    {
        return jwt;
    }

    public void setJwt(Jwt jwt)
    {
        this.jwt = jwt == null ? new Jwt() : jwt;
    }

    public Crypto getCrypto()
    {
        return crypto;
    }

    public void setCrypto(Crypto crypto)
    {
        this.crypto = crypto == null ? new Crypto() : crypto;
    }

    /** Access Token 签名与校验参数。 */
    public static class Jwt
    {
        /** HS512 密钥明文（由 AUTH_JWT_SECRET 注入，不落库不进 Git）。 */
        private String secret;
        /** 签发者，固定语义为 tymo-app。 */
        private String issuer = "tymo-app";
        /** 受众，固定语义为 tymo-app-api，与 B 端 tymo-admin-api 隔离。 */
        private String audience = "tymo-app-api";
        /** Access Token 有效期（秒），默认 2 小时。 */
        private long accessTtlSeconds = 7200L;
        /** 时钟偏移容忍（秒），默认 60 秒。 */
        private long clockSkewSeconds = 60L;

        public void validate()
        {
            if (isBlank(secret))
            {
                throw new IllegalStateException("AUTH_JWT_SECRET must be provided (no default secret allowed)");
            }
            if (secret.getBytes(StandardCharsets.UTF_8).length < 64)
            {
                throw new IllegalStateException("AUTH_JWT_SECRET must be at least 64 UTF-8 bytes for HS512");
            }
            if (isBlank(issuer) || isBlank(audience))
            {
                throw new IllegalStateException("tymo.app.auth.jwt.issuer/audience must not be blank");
            }
            if (accessTtlSeconds <= 0)
            {
                throw new IllegalStateException("tymo.app.auth.jwt.access-ttl-seconds must be positive");
            }
            if (clockSkewSeconds < 0)
            {
                throw new IllegalStateException("tymo.app.auth.jwt.clock-skew-seconds must not be negative");
            }
        }

        public String getSecret()
        {
            return secret;
        }

        public void setSecret(String secret)
        {
            this.secret = secret;
        }

        public String getIssuer()
        {
            return issuer;
        }

        public void setIssuer(String issuer)
        {
            this.issuer = issuer;
        }

        public String getAudience()
        {
            return audience;
        }

        public void setAudience(String audience)
        {
            this.audience = audience;
        }

        public long getAccessTtlSeconds()
        {
            return accessTtlSeconds;
        }

        public void setAccessTtlSeconds(long accessTtlSeconds)
        {
            this.accessTtlSeconds = accessTtlSeconds;
        }

        public long getClockSkewSeconds()
        {
            return clockSkewSeconds;
        }

        public void setClockSkewSeconds(long clockSkewSeconds)
        {
            this.clockSkewSeconds = clockSkewSeconds;
        }
    }

    /** 敏感数据加密参数（apple_refresh_token AES-GCM）。 */
    public static class Crypto
    {
        /** Base64 编码的 32 字节 AES-256 密钥（由 AUTH_CRYPTO_AES_KEY 注入）。 */
        private String aesKey;

        public void validate()
        {
            if (isBlank(aesKey))
            {
                throw new IllegalStateException("AUTH_CRYPTO_AES_KEY must be provided (no default key allowed)");
            }
            byte[] decoded;
            try
            {
                decoded = Base64.getDecoder().decode(aesKey.trim());
            }
            catch (IllegalArgumentException e)
            {
                throw new IllegalStateException("AUTH_CRYPTO_AES_KEY must be valid Base64", e);
            }
            if (decoded.length != 32)
            {
                throw new IllegalStateException("AUTH_CRYPTO_AES_KEY must decode to 32 bytes for AES-256");
            }
        }

        public String getAesKey()
        {
            return aesKey;
        }

        public void setAesKey(String aesKey)
        {
            this.aesKey = aesKey;
        }
    }

    private static boolean isBlank(String value)
    {
        return value == null || value.trim().isEmpty();
    }
}
