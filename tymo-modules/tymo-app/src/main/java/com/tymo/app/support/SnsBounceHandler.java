package com.tymo.app.support;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.net.HttpURLConnection;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.PublicKey;
import java.security.Signature;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Pattern;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.stereotype.Component;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;
import com.tymo.app.config.SnsProperties;
import com.tymo.app.mapper.AppEmailSendLogMapper;

/**
 * AWS SES → SNS 退信 / 投诉 Webhook 处理器。
 * <p>
 * 安全校验顺序：启用开关 → 消息类型与 Topic ARN 白名单 → 签名版本与时间戳 →
 * 证书 URL 白名单（HTTPS + 官方 SNS 域名，防 SSRF）→ RSA-SHA1 签名验签 →
 * MessageId 幂等去重 → 解析 SES 事件 → 硬退信/投诉写入邮箱黑名单并标记发信日志。
 * <p>
 * 仅处理 {@code Notification} 类型；订阅确认、伪造签名、错误 Topic、过期时间戳一律拒绝，
 * 不自动访问 SubscribeURL。验签公钥通过 {@link PublicKeyResolver} 注入，测试无需访问外网。
 *
 * @author tymo
 */
@Component
public class SnsBounceHandler
{
    public static final String REASON_BOUNCE = "SNS_BOUNCE";
    public static final String REASON_COMPLAINT = "SNS_COMPLAINT";

    private static final Duration IDEMPOTENCY_TTL = Duration.ofDays(7);
    private static final Pattern CERT_HOST_PATTERN =
            Pattern.compile("^sns\\.[a-z0-9-]+\\.amazonaws\\.com(\\.cn)?$");
    private static final int MAX_CERT_BYTES = 64 * 1024;

    private final SnsProperties properties;
    private final AppEmailSendLogMapper sendLogMapper;
    private final EmailBlacklist emailBlacklist;
    private final StringRedisTemplate redis;
    private final RedisKeyFactory keys;
    private final PublicKeyResolver keyResolver;
    private final ObjectMapper objectMapper = new ObjectMapper();

    /** 验签公钥解析器；默认实现从 AWS 官方 SNS 证书地址下载 X.509 证书。 */
    @FunctionalInterface
    public interface PublicKeyResolver
    {
        PublicKey resolve(String certUrl) throws Exception;
    }

    @Autowired
    public SnsBounceHandler(SnsProperties properties, AppEmailSendLogMapper sendLogMapper,
            EmailBlacklist emailBlacklist, StringRedisTemplate redis, RedisKeyFactory keys,
            ObjectProvider<PublicKeyResolver> resolverProvider)
    {
        this(properties, sendLogMapper, emailBlacklist, redis, keys,
                resolverProvider.getIfAvailable(() -> new DefaultPublicKeyResolver(properties)));
    }

    public SnsBounceHandler(SnsProperties properties, AppEmailSendLogMapper sendLogMapper,
            EmailBlacklist emailBlacklist, StringRedisTemplate redis, RedisKeyFactory keys,
            PublicKeyResolver keyResolver)
    {
        this.properties = properties;
        this.sendLogMapper = sendLogMapper;
        this.emailBlacklist = emailBlacklist;
        this.redis = redis;
        this.keys = keys;
        this.keyResolver = keyResolver;
    }

    /**
     * 校验并处理一条 SNS HTTP 通知。
     *
     * @param headers SNS 请求头（键大小写不敏感）
     * @param body    SNS 原始 JSON 报文
     * @throws SecurityException 签名、Topic、时间或类型校验失败
     */
    public void handle(Map<String, String> headers, String body)
    {
        if (!properties.isEnabled())
        {
            throw new SecurityException("SNS bounce handler is disabled");
        }
        if (headers == null || body == null || body.isBlank())
        {
            throw new SecurityException("Missing SNS headers or body");
        }
        JsonNode envelope;
        try
        {
            envelope = objectMapper.readTree(body);
        }
        catch (Exception ex)
        {
            throw new SecurityException("Malformed SNS payload");
        }

        String headerType = header(headers, "x-amz-sns-message-type");
        String type = text(envelope, "Type");
        if (!"Notification".equals(type) || !type.equals(headerType))
        {
            throw new SecurityException("Unsupported SNS message type");
        }
        String topicArn = text(envelope, "TopicArn");
        if (topicArn == null || !topicArn.equals(properties.getTopicArn()))
        {
            throw new SecurityException("SNS topic ARN mismatch");
        }
        if (!"1".equals(text(envelope, "SignatureVersion")))
        {
            throw new SecurityException("Unsupported SNS signature version");
        }
        String messageId = text(envelope, "MessageId");
        String timestamp = text(envelope, "Timestamp");
        String signature = text(envelope, "Signature");
        String certUrl = text(envelope, "SigningCertURL");
        if (isBlank(messageId) || isBlank(timestamp) || isBlank(signature) || isBlank(certUrl))
        {
            throw new SecurityException("Incomplete SNS signature fields");
        }
        assertFresh(timestamp);
        verifySignature(envelope, type, signature, certUrl);

        Boolean firstProcessed = redis.opsForValue().setIfAbsent(
                keys.snsMessage(messageId), "1", IDEMPOTENCY_TTL);
        if (!Boolean.TRUE.equals(firstProcessed))
        {
            return;
        }
        processSesMessage(text(envelope, "Message"));
    }

    private void assertFresh(String timestamp)
    {
        try
        {
            Instant sentAt = Instant.parse(timestamp);
            long skew = Math.abs(Duration.between(sentAt, Instant.now()).getSeconds());
            if (skew > properties.getMaxClockSkewSeconds())
            {
                throw new SecurityException("SNS notification timestamp out of range");
            }
        }
        catch (SecurityException ex)
        {
            throw ex;
        }
        catch (Exception ex)
        {
            throw new SecurityException("Invalid SNS timestamp");
        }
    }

    private void verifySignature(JsonNode envelope, String type, String signature, String certUrl)
    {
        try
        {
            PublicKey publicKey = keyResolver.resolve(certUrl);
            byte[] sigBytes = Base64.getDecoder().decode(signature);
            Signature verifier = Signature.getInstance("SHA1withRSA");
            verifier.initVerify(publicKey);
            verifier.update(canonicalString(envelope, type).getBytes(StandardCharsets.UTF_8));
            if (!verifier.verify(sigBytes))
            {
                throw new SecurityException("Invalid SNS signature");
            }
        }
        catch (SecurityException ex)
        {
            throw ex;
        }
        catch (Exception ex)
        {
            throw new SecurityException("SNS signature verification failed");
        }
    }

    /** AWS SNS SignatureVersion 1 规范串：按字母序拼接指定字段的 key\nvalue\n。 */
    static String canonicalString(JsonNode envelope, String type)
    {
        StringBuilder sb = new StringBuilder(512);
        appendField(sb, "Message", text(envelope, "Message"));
        appendField(sb, "MessageId", text(envelope, "MessageId"));
        if ("Notification".equals(type))
        {
            appendField(sb, "Subject", text(envelope, "Subject"));
        }
        else if ("SubscriptionConfirmation".equals(type))
        {
            appendField(sb, "SubscribeURL", text(envelope, "SubscribeURL"));
        }
        appendField(sb, "Timestamp", text(envelope, "Timestamp"));
        if (!"Notification".equals(type))
        {
            appendField(sb, "Token", text(envelope, "Token"));
        }
        appendField(sb, "TopicArn", text(envelope, "TopicArn"));
        appendField(sb, "Type", text(envelope, "Type"));
        return sb.toString();
    }

    private static void appendField(StringBuilder sb, String key, String value)
    {
        if (value != null)
        {
            sb.append(key).append('\n').append(value).append('\n');
        }
    }

    private void processSesMessage(String rawMessage)
    {
        if (isBlank(rawMessage))
        {
            return;
        }
        JsonNode message;
        try
        {
            message = objectMapper.readTree(rawMessage);
        }
        catch (Exception ex)
        {
            throw new SecurityException("Malformed SES notification message");
        }
        String notificationType = text(message, "notificationType");
        if ("Bounce".equals(notificationType))
        {
            JsonNode bounce = message.get("bounce");
            if (bounce != null && "Permanent".equals(text(bounce, "bounceType")))
            {
                blockRecipients(bounce.get("bouncedRecipients"), REASON_BOUNCE);
            }
        }
        else if ("Complaint".equals(notificationType))
        {
            JsonNode complaint = message.get("complaint");
            if (complaint != null)
            {
                blockRecipients(complaint.get("complainedRecipients"), REASON_COMPLAINT);
            }
        }
    }

    private void blockRecipients(JsonNode recipients, String reason)
    {
        if (recipients == null || !recipients.isArray())
        {
            return;
        }
        for (JsonNode recipient : recipients)
        {
            String address = text(recipient, "emailAddress");
            if (isBlank(address))
            {
                continue;
            }
            String email = address.trim().toLowerCase(Locale.ROOT);
            emailBlacklist.block(email, reason);
            sendLogMapper.markBounced(email, reason);
        }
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

    private static String header(Map<String, String> headers, String name)
    {
        for (Map.Entry<String, String> entry : headers.entrySet())
        {
            if (entry.getKey() != null && name.equalsIgnoreCase(entry.getKey()))
            {
                return entry.getValue();
            }
        }
        return null;
    }

    private static boolean isBlank(String value)
    {
        return value == null || value.isBlank();
    }

    /** 默认公钥解析器：仅允许 AWS 官方 SNS 证书域名，防止 SSRF。 */
    public static final class DefaultPublicKeyResolver implements PublicKeyResolver
    {
        private final SnsProperties properties;

        public DefaultPublicKeyResolver(SnsProperties properties)
        {
            this.properties = properties;
        }

        @Override
        public PublicKey resolve(String certUrl)
        {
            URI uri;
            try
            {
                uri = URI.create(certUrl);
            }
            catch (IllegalArgumentException ex)
            {
                throw new SecurityException("Invalid SNS signing certificate URL");
            }
            String host = uri.getHost();
            String path = uri.getPath();
            if (!"https".equalsIgnoreCase(uri.getScheme())
                    || host == null || !CERT_HOST_PATTERN.matcher(host.toLowerCase(Locale.ROOT)).matches()
                    || path == null || !path.endsWith(".pem")
                    || uri.getQuery() != null || uri.getFragment() != null || uri.getUserInfo() != null)
            {
                throw new SecurityException("SNS signing certificate URL is not allowed");
            }
            try
            {
                HttpURLConnection conn = (HttpURLConnection) uri.toURL().openConnection();
                conn.setConnectTimeout(properties.getConnectTimeoutMillis());
                conn.setReadTimeout(properties.getReadTimeoutMillis());
                conn.setRequestMethod("GET");
                int status = conn.getResponseCode();
                if (status != 200)
                {
                    throw new SecurityException("Failed to fetch SNS certificate: HTTP " + status);
                }
                byte[] pem = readLimited(conn.getInputStream(), MAX_CERT_BYTES);
                conn.disconnect();
                CertificateFactory factory = CertificateFactory.getInstance("X.509");
                X509Certificate certificate = (X509Certificate) factory.generateCertificate(
                        new java.io.ByteArrayInputStream(pem));
                return certificate.getPublicKey();
            }
            catch (SecurityException ex)
            {
                throw ex;
            }
            catch (Exception ex)
            {
                throw new SecurityException("Unable to load SNS signing certificate");
            }
        }

        private static byte[] readLimited(InputStream in, int limit) throws Exception
        {
            try (InputStream input = in; ByteArrayOutputStream out = new ByteArrayOutputStream())
            {
                byte[] buffer = new byte[4096];
                int total = 0;
                int read;
                while ((read = input.read(buffer)) != -1)
                {
                    total += read;
                    if (total > limit)
                    {
                        throw new SecurityException("SNS certificate exceeds size limit");
                    }
                    out.write(buffer, 0, read);
                }
                return out.toByteArray();
            }
        }
    }
}
