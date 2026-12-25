package com.tymo.app.support;

import java.io.InputStream;
import java.math.BigInteger;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.PublicKey;
import java.security.spec.RSAPublicKeySpec;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.Date;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.stream.Collectors;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Component;
import com.tymo.app.config.OAuthProperties;
import com.tymo.app.domain.AuthErrorCode;
import com.tymo.app.domain.AuthException;
import io.jsonwebtoken.Claims;
import io.jsonwebtoken.Jws;
import io.jsonwebtoken.JwtException;
import io.jsonwebtoken.Jwts;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;

/**
 * Apple 原生 SDK identityToken 验签、authorizationCode 换票与 revoke（T16）。
 * <p>
 * <ul>
 *   <li>{@link #verifyNativeIdentityToken}：校验 App 传入的 {@code identityToken}（仅 RS256、Apple JWKS 验签、
 *       {@code iss=https://appleid.apple.com}、{@code aud} 白名单、{@code exp}、可选 nonce、{@code sub}），
 *       返回 {@code sub}、邮箱（含中继标记与认证标记）；</li>
 *   <li>{@link #exchangeNativeCode}：用 {@code authorizationCode + 动态 ES256 client_secret} 向 Apple token 端点
 *       换取 {@code refresh_token}（原生 SDK 流程，不携带 {@code redirect_uri}）；</li>
 *   <li>{@link #revoke}/{@link #revokeWithRetry}：账号注销时调用 Apple revoke 端点吊销 refresh_token，
 *       已吊销（{@code invalid_grant}）视为幂等成功，传输/5xx 失败可按退避重试；</li>
 *   <li>Apple 返回 {@code invalid_grant}（授权码失效/撤销/过期）统一映射为 {@code AUTH-1009}，
 *       其余交换/验签失败为 {@code AUTH-1014}；日志与异常绝不输出 token / 邮箱明文。</li>
 * </ul>
 * HTTP 传输与公钥解析通过接口注入，默认实现分别基于 JDK {@link HttpClient} 与 Apple JWKS，
 * 测试环境可完全离线。
 *
 * @author tymo
 */
@Component
public class AppleTokenClient
{
    private static final Logger log = LoggerFactory.getLogger(AppleTokenClient.class);

    public static final String PROVIDER = AppleClientSecretSigner.PROVIDER;
    public static final String PROVIDER_NAME = "APPLE";
    public static final String PRIVATE_RELAY_DOMAIN_SUFFIX = "@privaterelay.appleid.com";

    private static final ObjectMapper MAPPER = new ObjectMapper();
    private static final String ALG_RS256 = "RS256";
    private static final long CLOCK_SKEW_SECONDS = 60L;
    private static final int MAX_TOKEN_LENGTH = 8192;
    private static final int MAX_REFRESH_TOKEN_LENGTH = 2048;
    private static final int MAX_EMAIL_LENGTH = 191;
    private static final int MAX_SUB_LENGTH = 191;
    private static final int MAX_JWKS_BYTES = 256 * 1024;
    private static final int REVOKE_MAX_ATTEMPTS = 3;
    private static final long REVOKE_BASE_BACKOFF_MILLIS = 100L;

    private final OAuthProperties properties;
    private final AppleClientSecretSigner secretSigner;
    private final PublicKeyResolver keyResolver;
    private final HttpTransport httpClient;

    /** HTTP 传输结果：状态码 + 响应体（非 2xx 也返回，由调用方按 Apple 错误码语义映射）。 */
    public record HttpResult(int status, String body)
    {
    }

    /** token / revoke 端点 HTTP 传输：以 application/x-www-form-urlencoded 提交表单并返回状态码与响应体。 */
    @FunctionalInterface
    public interface HttpTransport
    {
        HttpResult postForm(String url, Map<String, String> form);
    }

    /** 公钥解析：按 id_token header 的 kid 返回验签公钥；缺失/非法实现应抛出异常。 */
    @FunctionalInterface
    public interface PublicKeyResolver
    {
        PublicKey resolve(String kid) throws Exception;
    }

    /**
     * 验签通过后的 Apple 身份声明（不含 token 原文，toString 已脱敏）。
     *
     * @param sub            Apple 唯一用户标识
     * @param email          Apple 返回的邮箱（可能为私有中继地址），未返回时为 null
     * @param emailVerified  id_token 中 email_verified 是否为 true
     * @param privateRelay   是否为 Apple 私有中继邮箱（is_private_email 或 @privaterelay.appleid.com）
     * @param refreshToken   Apple refresh_token 明文，用于首次绑定加密落库与后续 revoke
     */
    public record AppleIdentity(String sub, String email, boolean emailVerified, boolean privateRelay,
            String refreshToken)
    {
        @Override
        public String toString()
        {
            return "AppleIdentity{sub='" + sub + "', emailVerified=" + emailVerified
                    + ", privateRelay=" + privateRelay + "}";
        }
    }

    @Autowired
    public AppleTokenClient(OAuthProperties properties, AppleClientSecretSigner secretSigner,
            ObjectProvider<PublicKeyResolver> resolverProvider)
    {
        this(properties, secretSigner,
                resolverProvider.getIfAvailable(() -> new JwksPublicKeyResolver(properties)),
                defaultTransport());
    }

    public AppleTokenClient(OAuthProperties properties, AppleClientSecretSigner secretSigner,
            PublicKeyResolver keyResolver, HttpTransport httpClient)
    {
        this.properties = properties;
        this.secretSigner = secretSigner;
        this.keyResolver = keyResolver;
        this.httpClient = httpClient;
    }

    /** 原生 Apple 登录授权码交换结果（refresh_token 用于后续注销 revoke）。 */
    public record AppleCodeTokens(String idToken, String refreshToken)
    {
        @Override
        public String toString()
        {
            return "AppleCodeTokens{refreshTokenPresent=" + (refreshToken != null && !refreshToken.isBlank()) + "}";
        }
    }

    /**
     * 原生 SDK 登录：校验 App 传入的 Apple {@code identityToken}（RS256 + Apple JWKS），
     * {@code aud} 支持 {@code allowed-audiences} 与 {@code client-id}（Bundle ID）白名单。
     * <p>
     * nonce 口径：App 在 {@code ASAuthorizationAppleIDRequest} 中传入 {@code SHA256(rawNonce)}，
     * 后端接收原始 {@code rawNonce} 并计算 SHA-256（小写 hex）与 {@code identityToken.nonce} 比对；
     * rawNonce 可选，但 token 带 nonce 而请求未带时拒绝。
     *
     * @param identityToken App 收到的 Apple identityToken
     * @param rawNonce      未哈希的原始 nonce，可为 null
     * @throws AuthException 任何格式/验签/声明校验失败均抛 AUTH-1014
     */
    public AppleIdentity verifyNativeIdentityToken(String identityToken, String rawNonce)
    {
        if (isBlank(identityToken) || identityToken.length() > MAX_TOKEN_LENGTH)
        {
            throw new AuthException(AuthErrorCode.AUTH_1014);
        }
        OAuthProperties.ProviderProperties config = properties.requireNativeProvider(PROVIDER);
        List<String> acceptedAudiences = properties.resolveAudiences(config);
        String expectedNonce = isBlank(rawNonce) ? null : sha256Hex(rawNonce);
        return verifyIdToken(identityToken, acceptedAudiences, expectedNonce, false, null);
    }

    /**
     * 原生 SDK 登录：使用 authorizationCode 向 Apple token 端点换取 refresh_token
     * （client_id 为 Bundle ID，动态 ES256 client_secret，**不携带 redirect_uri**）。
     * 若响应包含 id_token，则解析其 sub 必须与已验签的 identityToken sub 一致。
     *
     * @throws AuthException AUTH-1009 授权码已失效/被撤销/重复使用；AUTH-1014 其它交换失败
     */
    public AppleCodeTokens exchangeNativeCode(String code, String expectedSub)
    {
        if (isBlank(code) || code.length() > MAX_TOKEN_LENGTH || isBlank(expectedSub))
        {
            throw new AuthException(AuthErrorCode.AUTH_1014);
        }
        OAuthProperties.ProviderProperties config = properties.requireNativeProvider(PROVIDER);
        String tokenEndpoint = config.getTokenEndpoint();
        if (isBlank(tokenEndpoint) || !tokenEndpoint.startsWith("https://")
                || isBlank(config.getClientId()))
        {
            throw new AuthException(AuthErrorCode.AUTH_1014);
        }
        String clientSecret = secretSigner.createClientSecret();

        Map<String, String> form = new LinkedHashMap<>();
        form.put("grant_type", "authorization_code");
        form.put("code", code);
        form.put("client_id", config.getClientId());
        form.put("client_secret", clientSecret);

        HttpResult result;
        try
        {
            result = httpClient.postForm(tokenEndpoint, form);
        }
        catch (AuthException ex)
        {
            throw ex;
        }
        catch (RuntimeException ex)
        {
            log.warn("Apple token endpoint request failed: {}", ex.getClass().getSimpleName());
            throw new AuthException(AuthErrorCode.AUTH_1014);
        }
        if (result == null || isBlank(result.body()))
        {
            throw new AuthException(AuthErrorCode.AUTH_1014);
        }
        JsonNode root;
        try
        {
            root = MAPPER.readTree(result.body());
        }
        catch (Exception ex)
        {
            throw new AuthException(AuthErrorCode.AUTH_1014);
        }
        String error = text(root, "error");
        if (!isBlank(error))
        {
            if ("invalid_grant".equalsIgnoreCase(error))
            {
                throw new AuthException(AuthErrorCode.AUTH_1009);
            }
            log.warn("Apple token endpoint rejected native exchange: error={}", error);
            throw new AuthException(AuthErrorCode.AUTH_1014);
        }
        if (result.status() < 200 || result.status() >= 300)
        {
            log.warn("Apple token endpoint returned HTTP {}", result.status());
            throw new AuthException(AuthErrorCode.AUTH_1014);
        }
        String refreshToken = text(root, "refresh_token");
        if (isBlank(refreshToken) || refreshToken.length() > MAX_REFRESH_TOKEN_LENGTH)
        {
            throw new AuthException(AuthErrorCode.AUTH_1014);
        }
        String idToken = text(root, "id_token");
        if (!isBlank(idToken))
        {
            if (idToken.length() > MAX_TOKEN_LENGTH)
            {
                throw new AuthException(AuthErrorCode.AUTH_1014);
            }
            String responseSub = unverifiedSubject(idToken);
            if (!expectedSub.equals(responseSub))
            {
                log.warn("Apple token response subject mismatch");
                throw new AuthException(AuthErrorCode.AUTH_1014);
            }
        }
        return new AppleCodeTokens(idToken, refreshToken);
    }

    private AppleIdentity verifyIdToken(String idToken, List<String> acceptedAudiences,
            String expectedNonce, boolean nonceRequired, String refreshToken)
    {
        String algorithm;
        Claims claims;
        try
        {
            String kid = headerKid(idToken);
            PublicKey publicKey = keyResolver.resolve(kid);
            if (publicKey == null)
            {
                throw new AuthException(AuthErrorCode.AUTH_1014);
            }
            Jws<Claims> jws = Jwts.parser()
                    .verifyWith(publicKey)
                    .clockSkewSeconds(CLOCK_SKEW_SECONDS)
                    .build()
                    .parseSignedClaims(idToken);
            algorithm = jws.getHeader().getAlgorithm();
            claims = jws.getPayload();
        }
        catch (AuthException ex)
        {
            throw ex;
        }
        catch (JwtException | IllegalArgumentException ex)
        {
            log.debug("Rejected Apple id_token: {}", ex.getClass().getSimpleName());
            throw new AuthException(AuthErrorCode.AUTH_1014);
        }
        catch (Exception ex)
        {
            log.debug("Apple id_token verification error: {}", ex.getClass().getSimpleName());
            throw new AuthException(AuthErrorCode.AUTH_1014);
        }

        // 仅接受 RS256，拒绝 none / HS 系列等降级算法
        if (!ALG_RS256.equals(algorithm))
        {
            throw new AuthException(AuthErrorCode.AUTH_1014);
        }
        if (!AppleClientSecretSigner.APPLE_ISSUER.equals(claims.getIssuer()))
        {
            throw new AuthException(AuthErrorCode.AUTH_1014);
        }
        Set<String> audiences = claims.getAudience();
        if (audiences == null || audiences.isEmpty() || acceptedAudiences == null
                || acceptedAudiences.isEmpty() || audiences.stream().noneMatch(acceptedAudiences::contains))
        {
            throw new AuthException(AuthErrorCode.AUTH_1014);
        }
        Date expiration = claims.getExpiration();
        if (expiration == null || expiration.toInstant().isBefore(Instant.now().minusSeconds(CLOCK_SKEW_SECONDS)))
        {
            throw new AuthException(AuthErrorCode.AUTH_1014);
        }
        // 授权码流程 nonce 必须严格一致；原生流程 nonce 可选，传入则按约定哈希值比对
        String tokenNonce = claims.get("nonce", String.class);
        boolean nonceValid = isBlank(expectedNonce)
                ? !nonceRequired && isBlank(tokenNonce)
                : !isBlank(tokenNonce) && tokenNonce.equals(expectedNonce);
        if (!nonceValid)
        {
            throw new AuthException(AuthErrorCode.AUTH_1014);
        }
        String sub = claims.getSubject();
        if (isBlank(sub) || sub.length() > MAX_SUB_LENGTH || !sub.equals(sub.trim()))
        {
            throw new AuthException(AuthErrorCode.AUTH_1014);
        }

        String email = null;
        String rawEmail = claims.get("email", String.class);
        if (!isBlank(rawEmail))
        {
            String normalized = rawEmail.trim().toLowerCase(Locale.ROOT);
            if (normalized.length() <= MAX_EMAIL_LENGTH)
            {
                email = normalized;
            }
        }
        boolean emailVerified = isTrue(claims.get("email_verified"));
        boolean privateRelay = isTrue(claims.get("is_private_email"))
                || (email != null && email.endsWith(PRIVATE_RELAY_DOMAIN_SUFFIX));
        return new AppleIdentity(sub, email, emailVerified, privateRelay, refreshToken);
    }

    /**
     * 调用 Apple revoke 端点吊销 refresh_token。
     * <p>
     * 返回 {@code true} 表示已吊销或本就无效（{@code invalid_grant}，幂等成功）；
     * 返回 {@code false} 表示可重试失败（传输异常/5xx/限流等）。
     * 配置缺失或端点非法抛 {@code AUTH-1014}（不可重试）。
     */
    public boolean revoke(String refreshToken)
    {
        if (isBlank(refreshToken))
        {
            return false;
        }
        OAuthProperties.ProviderProperties config = properties.requireNativeProvider(PROVIDER);
        String revokeEndpoint = config.getRevokeEndpoint();
        if (isBlank(revokeEndpoint) || !revokeEndpoint.startsWith("https://"))
        {
            throw new AuthException(AuthErrorCode.AUTH_1014);
        }
        String clientSecret = secretSigner.createClientSecret();

        Map<String, String> form = new LinkedHashMap<>();
        form.put("client_id", config.getClientId());
        form.put("client_secret", clientSecret);
        form.put("token", refreshToken);
        form.put("token_type_hint", "refresh_token");

        HttpResult result;
        try
        {
            result = httpClient.postForm(revokeEndpoint, form);
        }
        catch (AuthException ex)
        {
            if (ex.getErrorCode() == AuthErrorCode.AUTH_1014)
            {
                return false;
            }
            throw ex;
        }
        catch (RuntimeException ex)
        {
            log.warn("Apple revoke request failed: {}", ex.getClass().getSimpleName());
            return false;
        }
        if (result == null)
        {
            return false;
        }
        if (result.status() >= 200 && result.status() < 300)
        {
            return true;
        }
        String error = null;
        try
        {
            error = text(MAPPER.readTree(result.body()), "error");
        }
        catch (Exception ignored)
        {
            // 响应体非 JSON 时按可重试失败处理
        }
        if ("invalid_grant".equalsIgnoreCase(error))
        {
            // token 已失效/已吊销：幂等成功
            return true;
        }
        log.warn("Apple revoke failed: HTTP {}, error={}", result.status(), error);
        return false;
    }

    /**
     * 带退避重试的 revoke 入口（供 T18 账号注销调用）：最多 3 次尝试，失败时日志仅记录次数与结果，
     * 不输出 refresh_token；配置缺失同样返回 false，避免阻断注销主链路。
     */
    public boolean revokeWithRetry(String refreshToken)
    {
        if (isBlank(refreshToken))
        {
            return false;
        }
        for (int attempt = 1; attempt <= REVOKE_MAX_ATTEMPTS; attempt++)
        {
            try
            {
                if (revoke(refreshToken))
                {
                    return true;
                }
            }
            catch (AuthException ex)
            {
                log.warn("Apple revoke not configured: {}", ex.getErrorCode().getCode());
                return false;
            }
            if (attempt < REVOKE_MAX_ATTEMPTS)
            {
                try
                {
                    Thread.sleep(REVOKE_BASE_BACKOFF_MILLIS * attempt);
                }
                catch (InterruptedException ex)
                {
                    Thread.currentThread().interrupt();
                    return false;
                }
            }
        }
        log.warn("Apple revoke exhausted retries: attempts={}", REVOKE_MAX_ATTEMPTS);
        return false;
    }

    private static String sha256Hex(String raw)
    {
        try
        {
            byte[] digest = MessageDigest.getInstance("SHA-256")
                    .digest(raw.getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(digest);
        }
        catch (NoSuchAlgorithmException ex)
        {
            throw new IllegalStateException("SHA-256 not available", ex);
        }
    }

    /** 仅解析 id_token payload 中的 sub 用于响应一致性校验（签名验证由 Apple token 端点 HTTPS 保证）。 */
    private static String unverifiedSubject(String idToken)
    {
        try
        {
            String[] parts = idToken.split("\\.");
            if (parts.length != 3)
            {
                throw new AuthException(AuthErrorCode.AUTH_1014);
            }
            JsonNode payload = MAPPER.readTree(new String(Base64.getUrlDecoder().decode(parts[1]),
                    StandardCharsets.UTF_8));
            return text(payload, "sub");
        }
        catch (AuthException ex)
        {
            throw ex;
        }
        catch (Exception ex)
        {
            throw new AuthException(AuthErrorCode.AUTH_1014);
        }
    }

    private static String headerKid(String idToken)
    {
        String[] parts = idToken.split("\\.");
        if (parts.length != 3)
        {
            throw new AuthException(AuthErrorCode.AUTH_1014);
        }
        try
        {
            byte[] headerBytes = Base64.getUrlDecoder().decode(parts[0]);
            JsonNode header = MAPPER.readTree(new String(headerBytes, StandardCharsets.UTF_8));
            if (!ALG_RS256.equals(text(header, "alg")))
            {
                throw new AuthException(AuthErrorCode.AUTH_1014);
            }
            String kid = text(header, "kid");
            if (isBlank(kid))
            {
                throw new AuthException(AuthErrorCode.AUTH_1014);
            }
            return kid;
        }
        catch (AuthException ex)
        {
            throw ex;
        }
        catch (Exception ex)
        {
            throw new AuthException(AuthErrorCode.AUTH_1014);
        }
    }

    /** Apple 的 email_verified / is_private_email 可能为布尔或字符串。 */
    private static boolean isTrue(Object claim)
    {
        if (claim instanceof Boolean bool)
        {
            return bool;
        }
        return claim != null && "true".equalsIgnoreCase(String.valueOf(claim));
    }

    private static String text(JsonNode node, String field)
    {
        if (node == null)
        {
            return null;
        }
        JsonNode value = node.get(field);
        return value == null || value.isNull() ? null : value.asString();
    }

    private static boolean isBlank(String value)
    {
        return value == null || value.isBlank();
    }

    private static HttpTransport defaultTransport()
    {
        HttpClient client = HttpClient.newBuilder()
                .connectTimeout(Duration.ofSeconds(5))
                .build();
        return (url, form) -> {
            String encoded = form.entrySet().stream()
                    .map(entry -> URLEncoder.encode(entry.getKey(), StandardCharsets.UTF_8)
                            + "=" + URLEncoder.encode(entry.getValue() == null ? "" : entry.getValue(),
                                    StandardCharsets.UTF_8))
                    .collect(Collectors.joining("&"));
            HttpRequest request = HttpRequest.newBuilder(URI.create(url))
                    .timeout(Duration.ofSeconds(10))
                    .header("Content-Type", "application/x-www-form-urlencoded")
                    .header("Accept", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofString(encoded))
                    .build();
            try
            {
                HttpResponse<String> response = client.send(request, HttpResponse.BodyHandlers.ofString());
                return new HttpResult(response.statusCode(), response.body());
            }
            catch (InterruptedException ex)
            {
                Thread.currentThread().interrupt();
                throw new IllegalStateException("Apple request interrupted", ex);
            }
            catch (Exception ex)
            {
                throw new IllegalStateException("Apple request failed", ex);
            }
        };
    }

    /**
     * 默认公钥解析器：从 Apple JWKS 端点（HTTPS）拉取 RSA 公钥并按 kid 缓存 1 小时，
     * 遇到未知 kid 时强制刷新一次（支持 Apple 密钥轮换）。
     */
    public static final class JwksPublicKeyResolver implements PublicKeyResolver
    {
        private static final long CACHE_TTL_MILLIS = 3_600_000L;

        private final OAuthProperties properties;
        private final Map<String, PublicKey> cache = new ConcurrentHashMap<>();
        private volatile long cacheExpiresAt = 0L;

        public JwksPublicKeyResolver(OAuthProperties properties)
        {
            this.properties = properties;
        }

        @Override
        public PublicKey resolve(String kid)
        {
            if (isBlank(kid))
            {
                throw new AuthException(AuthErrorCode.AUTH_1014);
            }
            long now = System.currentTimeMillis();
            if (now >= cacheExpiresAt || !cache.containsKey(kid))
            {
                refresh();
            }
            PublicKey key = cache.get(kid);
            if (key == null)
            {
                throw new AuthException(AuthErrorCode.AUTH_1014);
            }
            return key;
        }

        private void refresh()
        {
            OAuthProperties.ProviderProperties config = properties.requireNativeProvider(PROVIDER);
            String jwksUri = config.getJwksUri();
            if (isBlank(jwksUri) || !jwksUri.startsWith("https://"))
            {
                throw new AuthException(AuthErrorCode.AUTH_1014);
            }
            java.net.HttpURLConnection conn = null;
            try
            {
                conn = (java.net.HttpURLConnection) URI.create(jwksUri).toURL().openConnection();
                conn.setConnectTimeout(3000);
                conn.setReadTimeout(5000);
                conn.setRequestMethod("GET");
                if (conn.getResponseCode() != 200)
                {
                    throw new AuthException(AuthErrorCode.AUTH_1014);
                }
                String body;
                try (InputStream in = conn.getInputStream())
                {
                    byte[] data = in.readNBytes(MAX_JWKS_BYTES + 1);
                    if (data.length > MAX_JWKS_BYTES)
                    {
                        throw new AuthException(AuthErrorCode.AUTH_1014);
                    }
                    body = new String(data, StandardCharsets.UTF_8);
                }
                JsonNode keys = MAPPER.readTree(body).get("keys");
                if (keys == null || !keys.isArray())
                {
                    throw new AuthException(AuthErrorCode.AUTH_1014);
                }
                Map<String, PublicKey> fetched = new ConcurrentHashMap<>();
                for (JsonNode jwk : keys)
                {
                    String kty = text(jwk, "kty");
                    String kid = text(jwk, "kid");
                    String n = text(jwk, "n");
                    String e = text(jwk, "e");
                    if ("RSA".equals(kty) && !isBlank(kid) && !isBlank(n) && !isBlank(e))
                    {
                        PublicKey key = toRsaPublicKey(n, e);
                        if (key != null)
                        {
                            fetched.put(kid, key);
                        }
                    }
                }
                if (fetched.isEmpty())
                {
                    throw new AuthException(AuthErrorCode.AUTH_1014);
                }
                cache.clear();
                cache.putAll(fetched);
                cacheExpiresAt = System.currentTimeMillis() + CACHE_TTL_MILLIS;
            }
            catch (AuthException ex)
            {
                throw ex;
            }
            catch (Exception ex)
            {
                log.warn("Failed to refresh Apple JWKS: {}", ex.getClass().getSimpleName());
                throw new AuthException(AuthErrorCode.AUTH_1014);
            }
            finally
            {
                if (conn != null)
                {
                    conn.disconnect();
                }
            }
        }

        private static PublicKey toRsaPublicKey(String modulus, String exponent)
        {
            try
            {
                BigInteger n = new BigInteger(1, Base64.getUrlDecoder().decode(modulus));
                BigInteger e = new BigInteger(1, Base64.getUrlDecoder().decode(exponent));
                if (n.bitLength() < 2048)
                {
                    return null;
                }
                return KeyFactory.getInstance("RSA").generatePublic(new RSAPublicKeySpec(n, e));
            }
            catch (Exception ex)
            {
                return null;
            }
        }
    }
}
