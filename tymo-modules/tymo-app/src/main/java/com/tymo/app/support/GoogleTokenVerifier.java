package com.tymo.app.support;

import java.io.InputStream;
import java.math.BigInteger;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.PublicKey;
import java.security.spec.RSAPublicKeySpec;
import java.time.Instant;
import java.util.Base64;
import java.util.Date;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.regex.Pattern;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Component;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;
import com.tymo.app.config.OAuthProperties;
import com.tymo.app.domain.AuthErrorCode;
import com.tymo.app.domain.AuthException;
import io.jsonwebtoken.Claims;
import io.jsonwebtoken.Jws;
import io.jsonwebtoken.JwtException;
import io.jsonwebtoken.Jwts;

/**
 * Google OAuth token 交换与 {@code id_token} 验签（T15）。
 * <p>
 * 流程（App 原生 SDK 登录，无授权码交换）：App 直接提交 Google SDK 返回的 {@code idToken} →
 * 解析 header 取 {@code kid}/{@code alg} → 用 Google JWKS 公钥验签（仅接受 RS256）→
 * 校验 {@code iss}（Google 官方两个值）、{@code aud}（命中 allowed-audiences/client-id 白名单）、
 * {@code exp}（含时钟偏移容忍）、可选 {@code nonce}（若 token 带 nonce 则请求必须回传一致值）、
 * {@code sub} 与已认证邮箱（{@code email_verified=true}，未认证邮箱不得用于身份归并）。
 * 任何失败统一抛 {@code AUTH-1014}，不输出 token / 邮箱明文。
 * <p>
 * 公钥解析通过接口注入，默认实现基于 Google JWKS，测试环境无需访问外网。
 *
 * @author tymo
 */
@Component
public class GoogleTokenVerifier
{
    private static final Logger log = LoggerFactory.getLogger(GoogleTokenVerifier.class);

    public static final String PROVIDER = "google";
    public static final String PROVIDER_NAME = "GOOGLE";

    private static final ObjectMapper MAPPER = new ObjectMapper();
    private static final Set<String> VALID_ISSUERS = Set.of(
            "https://accounts.google.com", "accounts.google.com");
    private static final Pattern EMAIL_PATTERN =
            Pattern.compile("^[A-Za-z0-9._%+\\-]+@[A-Za-z0-9.\\-]+\\.[A-Za-z]{2,}$");
    private static final String ALG_RS256 = "RS256";
    private static final long CLOCK_SKEW_SECONDS = 60L;
    private static final int MAX_TOKEN_LENGTH = 8192;
    private static final int MAX_EMAIL_LENGTH = 191;
    private static final int MAX_NICKNAME_LENGTH = 64;
    private static final int MAX_AVATAR_LENGTH = 500;
    private static final int MAX_JWKS_BYTES = 256 * 1024;

    private final OAuthProperties properties;
    private final PublicKeyResolver keyResolver;

    /** 公钥解析：按 id_token header 的 kid 返回验签公钥；缺失/非法实现应抛出异常。 */
    @FunctionalInterface
    public interface PublicKeyResolver
    {
        PublicKey resolve(String kid) throws Exception;
    }

    /** 验签通过后的 Google 身份声明（不含任何 token 原文）。 */
    public record GoogleIdentity(String sub, String email, String name, String picture)
    {
        @Override
        public String toString()
        {
            return "GoogleIdentity{sub='" + sub + "', name='" + name + "'}";
        }
    }

    @Autowired
    public GoogleTokenVerifier(OAuthProperties properties, ObjectProvider<PublicKeyResolver> resolverProvider)
    {
        this(properties, resolverProvider.getIfAvailable(() -> new JwksPublicKeyResolver(properties)));
    }

    public GoogleTokenVerifier(OAuthProperties properties, PublicKeyResolver keyResolver)
    {
        this.properties = properties;
        this.keyResolver = keyResolver;
    }

    /**
     * 原生 SDK 登录：直接校验 App 传入的 Google {@code id_token}（RS256 + Google JWKS），
     * 不经过授权码交换。接受配置中的 {@code allowed-audiences} 与 {@code client-id} 受众白名单；
     * {@code nonce} 可选，若传入则必须与 token 内 nonce 完全一致，token 带 nonce 而请求未带时拒绝。
     *
     * @param idToken App SDK 返回的 id_token
     * @param nonce   App 授权时传入的原始 nonce，可为 null
     * @throws AuthException 任何格式/验签/声明校验失败均抛 AUTH-1014
     */
    public GoogleIdentity verifyNativeIdToken(String idToken, String nonce)
    {
        if (isBlank(idToken) || idToken.length() > MAX_TOKEN_LENGTH)
        {
            throw new AuthException(AuthErrorCode.AUTH_1014);
        }
        OAuthProperties.ProviderProperties config = properties.requireNativeProvider(PROVIDER);
        List<String> acceptedAudiences = properties.resolveAudiences(config);
        return verifyIdToken(idToken, acceptedAudiences, nonce, false);
    }

    private GoogleIdentity verifyIdToken(String idToken, List<String> acceptedAudiences, String nonce,
            boolean nonceRequired)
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
            log.debug("Rejected Google id_token: {}", ex.getClass().getSimpleName());
            throw new AuthException(AuthErrorCode.AUTH_1014);
        }
        catch (Exception ex)
        {
            log.debug("Google id_token verification error: {}", ex.getClass().getSimpleName());
            throw new AuthException(AuthErrorCode.AUTH_1014);
        }

        // 仅接受 RS256，拒绝 none / HS 系列等降级算法
        if (!ALG_RS256.equals(algorithm))
        {
            throw new AuthException(AuthErrorCode.AUTH_1014);
        }
        String issuer = claims.getIssuer();
        if (issuer == null || !VALID_ISSUERS.contains(issuer))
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
        // 授权码流程 nonce 必须严格一致；原生流程 nonce 可选，但传入则必须一致且 token 不得携带未校验 nonce
        String tokenNonce = claims.get("nonce", String.class);
        boolean nonceValid = isBlank(nonce)
                ? !nonceRequired && isBlank(tokenNonce)
                : !isBlank(tokenNonce) && tokenNonce.equals(nonce);
        if (!nonceValid)
        {
            throw new AuthException(AuthErrorCode.AUTH_1014);
        }

        String sub = claims.getSubject();
        if (isBlank(sub) || sub.length() > 191 || !sub.equals(sub.trim()))
        {
            throw new AuthException(AuthErrorCode.AUTH_1014);
        }
        String rawEmail = claims.get("email", String.class);
        if (isBlank(rawEmail))
        {
            throw new AuthException(AuthErrorCode.AUTH_1014);
        }
        String email = rawEmail.trim().toLowerCase(Locale.ROOT);
        if (email.length() > MAX_EMAIL_LENGTH || !EMAIL_PATTERN.matcher(email).matches())
        {
            throw new AuthException(AuthErrorCode.AUTH_1014);
        }
        // 未认证邮箱不得用于自动归并，直接拒绝
        if (!isEmailVerified(claims.get("email_verified")))
        {
            throw new AuthException(AuthErrorCode.AUTH_1014);
        }
        return new GoogleIdentity(sub, email,
                truncate(claims.get("name", String.class), MAX_NICKNAME_LENGTH),
                truncate(claims.get("picture", String.class), MAX_AVATAR_LENGTH));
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

    private static boolean isEmailVerified(Object claim)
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

    private static String truncate(String value, int maxLength)
    {
        if (value == null)
        {
            return null;
        }
        String trimmed = value.trim();
        if (trimmed.isEmpty())
        {
            return null;
        }
        return trimmed.length() <= maxLength ? trimmed : trimmed.substring(0, maxLength);
    }

    private static boolean isBlank(String value)
    {
        return value == null || value.isBlank();
    }

    /**
     * 默认公钥解析器：从 Google JWKS 端点（HTTPS）拉取 RSA 公钥并按 kid 缓存 1 小时，
     * 遇到未知 kid 时强制刷新一次（支持 Google 密钥轮换）。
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
            try
            {
                HttpURLConnectionHolder holder = HttpURLConnectionHolder.open(jwksUri);
                String body = holder.readBody(MAX_JWKS_BYTES);
                JsonNode root = MAPPER.readTree(body);
                JsonNode keys = root.get("keys");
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
                log.warn("Failed to refresh Google JWKS: {}", ex.getClass().getSimpleName());
                throw new AuthException(AuthErrorCode.AUTH_1014);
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

    /** 受限读取的 HTTP GET 辅助（JWKS 拉取，限制响应体大小防内存耗尽）。 */
    private static final class HttpURLConnectionHolder
    {
        private final java.net.HttpURLConnection connection;

        private HttpURLConnectionHolder(java.net.HttpURLConnection connection)
        {
            this.connection = connection;
        }

        static HttpURLConnectionHolder open(String uri) throws Exception
        {
            java.net.HttpURLConnection conn =
                    (java.net.HttpURLConnection) URI.create(uri).toURL().openConnection();
            conn.setConnectTimeout(3000);
            conn.setReadTimeout(5000);
            conn.setRequestMethod("GET");
            int status = conn.getResponseCode();
            if (status != 200)
            {
                conn.disconnect();
                throw new AuthException(AuthErrorCode.AUTH_1014);
            }
            return new HttpURLConnectionHolder(conn);
        }

        String readBody(int limit) throws Exception
        {
            try (InputStream in = connection.getInputStream())
            {
                byte[] data = in.readNBytes(limit + 1);
                if (data.length > limit)
                {
                    throw new AuthException(AuthErrorCode.AUTH_1014);
                }
                return new String(data, StandardCharsets.UTF_8);
            }
            finally
            {
                connection.disconnect();
            }
        }
    }
}
