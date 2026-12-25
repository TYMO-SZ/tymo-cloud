package com.tymo.app.service;

import java.security.SecureRandom;
import java.time.Duration;
import java.time.LocalDateTime;
import java.util.List;
import java.util.Locale;
import java.util.UUID;
import java.util.regex.Pattern;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.data.redis.core.script.DefaultRedisScript;
import org.springframework.stereotype.Service;
import com.tymo.app.domain.AuthErrorCode;
import com.tymo.app.domain.AuthException;
import com.tymo.app.domain.entity.AppEmailSendLog;
import com.tymo.app.mapper.AppEmailSendLogMapper;
import com.tymo.app.security.CryptoService;
import com.tymo.app.security.RateLimiter;
import com.tymo.app.support.EmailBlacklist;
import com.tymo.app.support.RedisKeyFactory;
import com.tymo.app.support.SesMailSender;
import com.tymo.app.support.VerifyCodeMailTemplate;

/**
 * 邮箱验证码签发与一次性校验服务。
 * <p>
 * - 6 位数字验证码由 {@link SecureRandom} 生成，Redis 只存 {@code salt:hash}（SHA-256），
 *   TTL 5 分钟；明文验证码绝不写入日志、Redis 或异常信息。
 * - 发码前先由 {@link RateLimiter} 原子占用配额；SES 发送成功后才写入验证码键，
 *   避免发信失败留下不可用的验证码。
 * - 校验使用原子 GETDEL：无论正确与否，取出即销毁，防止同一验证码重复使用或并发爆破。
 * - 发码前校验黑名单（命中抛 AUTH-1015），每次 SES 发信成功/失败均写 {@code app_email_send_log}，
 *   携带 requestId 供链路追踪；审计写失败不阻断主流程。
 *
 * @author tymo
 */
@Service
public class EmailCodeService
{
    public static final int CODE_TTL_MINUTES = 5;
    private static final Logger log = LoggerFactory.getLogger(EmailCodeService.class);
    private static final String FAIL_SES_UNAVAILABLE = "SES_UNAVAILABLE";

    private static final Pattern CODE_PATTERN = Pattern.compile("^[0-9]{6}$");
    private static final DefaultRedisScript<String> GET_AND_DELETE = new DefaultRedisScript<>(
            "local v = redis.call('GET', KEYS[1]) "
                    + "if v then redis.call('DEL', KEYS[1]) end "
                    + "return v",
            String.class);

    private final StringRedisTemplate redis;
    private final RedisKeyFactory keys;
    private final CryptoService cryptoService;
    private final RateLimiter rateLimiter;
    private final SesMailSender sesMailSender;
    private final EmailBlacklist emailBlacklist;
    private final AppEmailSendLogMapper sendLogMapper;
    private final SecureRandom secureRandom = new SecureRandom();

    public EmailCodeService(StringRedisTemplate redis, RedisKeyFactory keys, CryptoService cryptoService,
            RateLimiter rateLimiter, SesMailSender sesMailSender)
    {
        this(redis, keys, cryptoService, rateLimiter, sesMailSender, null, null);
    }

    @org.springframework.beans.factory.annotation.Autowired
    public EmailCodeService(StringRedisTemplate redis, RedisKeyFactory keys, CryptoService cryptoService,
            RateLimiter rateLimiter, SesMailSender sesMailSender,
            EmailBlacklist emailBlacklist, AppEmailSendLogMapper sendLogMapper)
    {
        this.redis = redis;
        this.keys = keys;
        this.cryptoService = cryptoService;
        this.rateLimiter = rateLimiter;
        this.sesMailSender = sesMailSender;
        this.emailBlacklist = emailBlacklist;
        this.sendLogMapper = sendLogMapper;
    }

    /** 发信结果追踪信息（requestId / messageId）。 */
    public record CodeSendResult(String email, VerifyCodeMailTemplate.Scene scene,
            String requestId, String messageId)
    {
    }

    /**
     * 生成并发送验证码。黑名单命中抛 AUTH-1015，限流超限抛 AUTH-1005，
     * 邮件服务不可用抛 AUTH-1017。
     */
    public CodeSendResult sendCode(VerifyCodeMailTemplate.Scene scene, String rawEmail, String ip)
    {
        if (scene == null || rawEmail == null || rawEmail.isBlank())
        {
            throw new IllegalArgumentException("scene and email are required");
        }
        String email = rawEmail.trim().toLowerCase(Locale.ROOT);
        if (emailBlacklist != null)
        {
            emailBlacklist.assertNotBlocked(email);
        }
        rateLimiter.assertCanSendCode(scene, email, ip);

        String code = String.format(Locale.ROOT, "%06d", secureRandom.nextInt(1_000_000));
        String salt = cryptoService.generateOtpSalt();
        String hash = cryptoService.hashOtp(code, salt);
        VerifyCodeMailTemplate.MailContent content =
                VerifyCodeMailTemplate.render(scene, code, CODE_TTL_MINUTES);
        String requestId = UUID.randomUUID().toString().replace("-", "");

        SesMailSender.SendResult sent;
        try
        {
            sent = sesMailSender.send(email, content, requestId);
        }
        catch (AuthException | IllegalStateException ex)
        {
            recordSend(email, scene, ip, requestId, false, FAIL_SES_UNAVAILABLE);
            if (ex instanceof AuthException authException)
            {
                throw authException;
            }
            throw new AuthException(AuthErrorCode.AUTH_1017);
        }
        recordSend(email, scene, ip, requestId, true, null);

        redis.opsForValue().set(keys.otpCode(scene.name(), email), salt + ":" + hash,
                Duration.ofMinutes(CODE_TTL_MINUTES));
        return new CodeSendResult(email, scene, sent.requestId(), sent.messageId());
    }

    private void recordSend(String email, VerifyCodeMailTemplate.Scene scene, String ip,
            String requestId, boolean success, String failReason)
    {
        if (sendLogMapper == null)
        {
            return;
        }
        try
        {
            AppEmailSendLog entry = new AppEmailSendLog();
            entry.setEmail(email);
            entry.setScene(scene.name());
            entry.setIpaddr(ip == null || ip.isBlank() ? null : ip.trim().substring(0, Math.min(64, ip.trim().length())));
            entry.setStatus(success ? "0" : "1");
            entry.setFailReason(failReason);
            entry.setSendTime(LocalDateTime.now());
            entry.setRequestId(requestId);
            sendLogMapper.insert(entry);
        }
        catch (Exception ex)
        {
            log.error("Failed to write app_email_send_log: scene={}, requestId={}, type={}",
                    scene.name(), requestId, ex.getClass().getSimpleName());
        }
    }

    /**
     * 校验验证码并原子销毁。格式非法、不存在或不一致均统一抛 AUTH-1004。
     */
    public void verifyCode(VerifyCodeMailTemplate.Scene scene, String rawEmail, String rawCode)
    {
        if (scene == null || rawEmail == null || rawEmail.isBlank())
        {
            throw new IllegalArgumentException("scene and email are required");
        }
        if (rawCode == null || !CODE_PATTERN.matcher(rawCode).matches())
        {
            throw new AuthException(AuthErrorCode.AUTH_1004);
        }
        String email = rawEmail.trim().toLowerCase(Locale.ROOT);
        String stored = redis.execute(GET_AND_DELETE, List.of(keys.otpCode(scene.name(), email)));
        if (stored == null || stored.isBlank())
        {
            throw new AuthException(AuthErrorCode.AUTH_1004);
        }
        int separator = stored.indexOf(':');
        if (separator <= 0 || separator == stored.length() - 1
                || !cryptoService.matchesOtp(rawCode, stored.substring(0, separator),
                        stored.substring(separator + 1)))
        {
            throw new AuthException(AuthErrorCode.AUTH_1004);
        }
    }
}
