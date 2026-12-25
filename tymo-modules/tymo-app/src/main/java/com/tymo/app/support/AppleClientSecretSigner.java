package com.tymo.app.support;

import java.security.KeyFactory;
import java.security.PrivateKey;
import java.security.interfaces.ECPrivateKey;
import java.security.spec.ECParameterSpec;
import java.security.spec.PKCS8EncodedKeySpec;
import java.time.Instant;
import java.util.Base64;
import java.util.Date;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;
import com.tymo.app.config.OAuthProperties;
import com.tymo.app.domain.AuthErrorCode;
import com.tymo.app.domain.AuthException;
import io.jsonwebtoken.Jwts;

/**
 * Apple {@code client_secret} ES256 动态签发（T16）。
 * <p>
 * Apple 强制要求 {@code client_secret} 为 ES256 签名 JWT（与 App Access Token 的 HS512 密钥体系完全独立）：
 * <ul>
 *   <li>header：{@code alg=ES256}、{@code kid=<Key ID>}</li>
 *   <li>payload：{@code iss=<Team ID>}、{@code iat}、{@code exp}（≤ 6 个月，默认 1 小时）、
 *       {@code aud=https://appleid.apple.com}（单字符串）、{@code sub=<Bundle ID / Service ID>}</li>
 * </ul>
 * 私钥仅由环境变量 {@code AUTH_APPLE_PRIVATE_KEY} 以 PKCS#8 PEM 形式注入，不写配置文件、不落日志。
 * 配置缺失或私钥非法统一返回 {@code AUTH-1014}（fail closed），不输出任何密钥片段。
 *
 * @author tymo
 */
@Component
public class AppleClientSecretSigner
{
    private static final Logger log = LoggerFactory.getLogger(AppleClientSecretSigner.class);

    /** provider 标识（与 OAuthProperties.providers 的 key 一致） */
    public static final String PROVIDER = "apple";
    public static final String APPLE_ISSUER = "https://appleid.apple.com";
    /** Apple 允许的 client_secret 最长有效期：6 个月（15777000 秒） */
    public static final long MAX_TTL_SECONDS = 15_777_000L;
    /** 允许的时钟偏移（秒），用于预签时回溯 iat 少量时间以容忍时钟漂移 */
    private static final long CLOCK_SKEW_SECONDS = 30L;
    private static final int P256_FIELD_SIZE_BITS = 256;
    private static final int MIN_PEM_BYTES = 64;
    private static final int MAX_PEM_BYTES = 8 * 1024;

    private final OAuthProperties properties;

    public AppleClientSecretSigner(OAuthProperties properties)
    {
        this.properties = properties;
    }

    /**
     * 按当前配置动态生成 Apple {@code client_secret} JWT。
     *
     * @throws AuthException AUTH-1014 配置缺失、私钥非法或有效期超限
     */
    public String createClientSecret()
    {
        OAuthProperties.ProviderProperties config = properties.requireNativeProvider(PROVIDER);
        return createClientSecret(config.getClientId(), config.getTeamId(), config.getKeyId(),
                config.getPrivateKey(), config.getSecretTtlSeconds(), Instant.now());
    }

    /**
     * 生成指定签发时间的 {@code client_secret}（包内可见供测试注入固定时钟）。
     */
    public String createClientSecret(String clientId, String teamId, String keyId, String privateKeyPem,
            long ttlSeconds, Instant issuedAt)
    {
        if (isBlank(clientId) || isBlank(teamId) || isBlank(keyId) || isBlank(privateKeyPem))
        {
            throw new AuthException(AuthErrorCode.AUTH_1014);
        }
        if (ttlSeconds <= 0 || ttlSeconds > MAX_TTL_SECONDS)
        {
            throw new AuthException(AuthErrorCode.AUTH_1014);
        }
        Instant issued = issuedAt == null ? Instant.now() : issuedAt;
        Instant expires = issued.plusSeconds(ttlSeconds);
        PrivateKey privateKey = parsePrivateKey(privateKeyPem);
        try
        {
            return Jwts.builder()
                    .header().keyId(keyId.trim()).and()
                    .issuer(teamId.trim())
                    .subject(clientId.trim())
                    .audience().single(APPLE_ISSUER)
                    .issuedAt(Date.from(issued))
                    .expiration(Date.from(expires))
                    .signWith(privateKey, Jwts.SIG.ES256)
                    .compact();
        }
        catch (RuntimeException ex)
        {
            log.warn("Failed to sign Apple client_secret: {}", ex.getClass().getSimpleName());
            throw new AuthException(AuthErrorCode.AUTH_1014);
        }
    }

    /**
     * 解析 PKCS#8 PEM 私钥，仅接受 EC P-256（ES256 要求）。支持真实换行、{@code \n} 转义单行与裸 Base64。
     */
    private static PrivateKey parsePrivateKey(String pem)
    {
        try
        {
            String normalized = pem.replace("\\n", "\n").trim();
            String base64 = normalized
                    .replaceAll("-----BEGIN [A-Z ]*PRIVATE KEY-----", "")
                    .replaceAll("-----END [A-Z ]*PRIVATE KEY-----", "")
                    .replaceAll("\\s", "");
            if (base64.isEmpty() || base64.length() > MAX_PEM_BYTES)
            {
                throw new AuthException(AuthErrorCode.AUTH_1014);
            }
            byte[] der = Base64.getDecoder().decode(base64);
            if (der.length < MIN_PEM_BYTES)
            {
                throw new AuthException(AuthErrorCode.AUTH_1014);
            }
            PrivateKey key = KeyFactory.getInstance("EC").generatePrivate(new PKCS8EncodedKeySpec(der));
            if (!(key instanceof ECPrivateKey ecKey))
            {
                throw new AuthException(AuthErrorCode.AUTH_1014);
            }
            ECParameterSpec params = ecKey.getParams();
            if (params == null || params.getCurve() == null
                    || params.getCurve().getField().getFieldSize() != P256_FIELD_SIZE_BITS)
            {
                // 非 P-256 密钥无法用于 ES256，直接拒绝
                throw new AuthException(AuthErrorCode.AUTH_1014);
            }
            return key;
        }
        catch (AuthException ex)
        {
            throw ex;
        }
        catch (Exception ex)
        {
            log.warn("Invalid Apple private key: {}", ex.getClass().getSimpleName());
            throw new AuthException(AuthErrorCode.AUTH_1014);
        }
    }

    private static boolean isBlank(String value)
    {
        return value == null || value.isBlank();
    }
}
