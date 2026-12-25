package com.tymo.app.service;

import java.time.Duration;
import java.time.Instant;
import java.time.LocalDateTime;
import java.util.List;
import java.util.Locale;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;
import org.springframework.transaction.support.TransactionOperations;
import com.tymo.app.domain.AuthErrorCode;
import com.tymo.app.domain.AuthException;
import com.tymo.app.domain.ConsentAction;
import com.tymo.app.domain.LoginType;
import com.tymo.app.domain.entity.AppPrivacyPolicy;
import com.tymo.app.domain.entity.AppUser;
import com.tymo.app.domain.entity.AppUserOauth;
import com.tymo.app.dto.request.AccountDeleteRequest;
import com.tymo.app.mapper.AppUserMapper;
import com.tymo.app.mapper.AppUserOauthMapper;
import com.tymo.app.security.AuthContext;
import com.tymo.app.security.CryptoService;
import com.tymo.app.security.RateLimiter;
import com.tymo.app.support.AppleTokenClient;
import com.tymo.app.support.AuditRecorder;
import com.tymo.app.support.DeviceInfo;

/**
 * 账号注销与身份释放（T18，对应 SC-4、SC-8）。
 * <p>
 * 敏感操作需重新验证身份（设计文档 4.6 / 安全约束 8）：
 * <ul>
 *   <li><b>密码路径</b>：请求携带 {@code password}，BCrypt 校验；连续失败 5 次锁定 15 分钟
 *       （复用 {@link RateLimiter}，与登录失败计数一致）。</li>
 *   <li><b>重新授权路径</b>：无密码或未提交密码时，要求当前会话由已绑定的 Google/Apple 渠道，
 *       或通过邮箱验证码登录（登录即注册后的无密码账号），在近 5 分钟内新建；否则 {@code AUTH-1016} 要求重新认证。</li>
 * </ul>
 * 校验通过后：
 * <ol>
 *   <li>先对 Apple 绑定调用 {@code revokeWithRetry} 吊销 refresh_token（失败不阻断注销，由重试队列兜底）；</li>
 *   <li>单 DB 事务内：软删 {@code app_user}（{@code del_flag='2'}、{@code deleted_at}），
 *       将邮箱改写为 {@code deleted+{user_no}@{domain}} 释放唯一约束（原邮箱为空则保持 NULL），
 *       清空 {@code apple_refresh_token} 并删除该用户全部 {@code app_user_oauth} 绑定，
 *       写 {@code app_auth_log(DELETE, 0)} 与 {@code app_consent_log(WITHDRAW)} 留痕，
 *       清理全端 Redis 会话并递增 {@code ver:{uid}}（所有旧 Access/Refresh Token 立即失效）；</li>
 *   <li>DB 写入之后执行 Redis 会话清理，Redis 异常时事务回滚，避免「账号已删但令牌仍可用」。</li>
 * </ol>
 * 注销后原邮箱可重新注册（新 {@code user_id}/{@code user_no}），{@code user_no} 不复用；
 * 日志不输出密码、refresh_token 等敏感信息。
 *
 * @author tymo
 */
@Service
public class AccountService
{
    private static final Logger log = LoggerFactory.getLogger(AccountService.class);

    /** 注销占位邮箱前缀：deleted+{user_no}@{domain} */
    private static final String TOMBSTONE_PREFIX = "deleted+";
    private static final String FALLBACK_DOMAIN = "deleted.invalid";
    private static final int MAX_EMAIL_LENGTH = 191;
    private static final int MAX_VERSION_LENGTH = 32;
    private static final String UNKNOWN_VERSION = "UNKNOWN";

    private static final String STATUS_ACTIVE = "0";
    private static final String DEL_FLAG_EXISTS = "0";
    private static final String UPDATE_BY_APP = "APP";
    private static final String LOGIN_GOOGLE = "GOOGLE";
    private static final String LOGIN_APPLE = "APPLE";
    private static final String LOGIN_EMAIL = "EMAIL";

    /** 敏感操作 OAuth 重新授权有效期：近 5 分钟内认证（设计文档安全约束 8）。 */
    private static final Duration OAUTH_REAUTH_WINDOW = Duration.ofMinutes(5);
    private static final long CLOCK_SKEW_SECONDS = 60L;

    private final AppUserMapper userMapper;
    private final AppUserOauthMapper userOauthMapper;
    private final CryptoService cryptoService;
    private final SessionService sessionService;
    private final RateLimiter rateLimiter;
    private final AppleTokenClient appleTokenClient;
    private final PrivacyPolicyService privacyPolicyService;
    private final AuditRecorder auditRecorder;
    private final TransactionOperations transactionOperations;

    public AccountService(AppUserMapper userMapper, AppUserOauthMapper userOauthMapper,
            CryptoService cryptoService, SessionService sessionService, RateLimiter rateLimiter,
            AppleTokenClient appleTokenClient, PrivacyPolicyService privacyPolicyService,
            AuditRecorder auditRecorder, TransactionOperations transactionOperations)
    {
        this.userMapper = userMapper;
        this.userOauthMapper = userOauthMapper;
        this.cryptoService = cryptoService;
        this.sessionService = sessionService;
        this.rateLimiter = rateLimiter;
        this.appleTokenClient = appleTokenClient;
        this.privacyPolicyService = privacyPolicyService;
        this.auditRecorder = auditRecorder;
        this.transactionOperations = transactionOperations;
    }

    /**
     * 账号注销：校验身份 → Apple revoke → 事务内软删/释放邮箱/解绑/审计/全端下线。
     *
     * @param auth    当前登录用户（业务 JWT 解析结果）
     * @param request 注销请求（password 可为空，走 OAuth 重新授权校验）
     * @param device  设备与客户端 IP
     * @throws AuthException AUTH-1016 未鉴权或需重新 OAuth 授权；AUTH-1002 账号不存在/停用/已注销；
     *                       AUTH-1011 OAuth-only 账号提交密码；AUTH-1010 密码连续失败锁定；
     *                       AUTH-1001 密码错误
     */
    public void delete(AuthContext.AuthenticatedUser auth, AccountDeleteRequest request, DeviceInfo device)
    {
        if (auth == null)
        {
            throw new AuthException(AuthErrorCode.AUTH_1016);
        }
        if (request == null)
        {
            throw new IllegalArgumentException("delete request is required");
        }
        AppUser user = userMapper.selectByUserId(auth.userId());
        if (user == null || !isActive(user))
        {
            auditRecorder.record(LoginType.DELETE, user == null ? null : user.getUserId(),
                    user == null ? null : user.getEmail(), device, false, AuthErrorCode.AUTH_1002);
            throw new AuthException(AuthErrorCode.AUTH_1002);
        }

        verifyIdentity(auth, user, request.password(), device);

        List<AppUserOauth> bindings = userOauthMapper.selectByUserId(user.getUserId());
        // Apple 合规：先调用 revoke（带退避重试），失败仅告警不阻断注销
        revokeAppleTokens(user.getUserId(), bindings);

        LocalDateTime now = LocalDateTime.now();
        String originalEmail = user.getEmail();
        String tombstoneEmail = tombstoneEmail(originalEmail, user.getUserNo(), user.getUserId());
        String consentVersion = resolveConsentVersion(user);

        transactionOperations.executeWithoutResult(status -> {
            int updated = userMapper.markDeleted(user.getUserId(), tombstoneEmail, now, UPDATE_BY_APP);
            if (updated != 1)
            {
                // 并发注销：已被其他请求删除，回滚本事务
                throw new AuthException(AuthErrorCode.AUTH_1002);
            }
            if (bindings != null)
            {
                for (AppUserOauth binding : bindings)
                {
                    if (binding.getAppleRefreshToken() != null && !binding.getAppleRefreshToken().isBlank())
                    {
                        userOauthMapper.updateAppleRefreshToken(binding.getId(), null, UPDATE_BY_APP, now);
                    }
                }
            }
            userOauthMapper.deleteByUserId(user.getUserId());
            auditRecorder.record(LoginType.DELETE, user.getUserId(), originalEmail, device, true, null);
            // 注销同时撤回隐私同意留痕（保留 app_user 历史字段作合规存证）
            auditRecorder.recordConsent(user.getUserId(), consentVersion, ConsentAction.WITHDRAW, device);
            // 先 DB 写入后清 Redis：Redis 异常导致事务回滚，不会出现「账号已删但旧令牌仍在线」
            sessionService.revokeAllDevices(user.getUserId());
        });
        log.info("App account deleted: userId={}", user.getUserId());
    }

    /** 身份复核：密码优先；未提交密码时要求近 5 分钟内通过已绑定 OAuth 渠道新建的会话。 */
    private void verifyIdentity(AuthContext.AuthenticatedUser auth, AppUser user, String rawPassword,
            DeviceInfo device)
    {
        boolean hasPassword = user.getPassword() != null && !user.getPassword().isBlank();
        if (rawPassword != null && !rawPassword.isEmpty())
        {
            if (!hasPassword)
            {
                auditRecorder.record(LoginType.DELETE, user.getUserId(), user.getEmail(), device,
                        false, AuthErrorCode.AUTH_1011);
                throw new AuthException(AuthErrorCode.AUTH_1011);
            }
            String limiterKey = rateLimiterKey(user);
            try
            {
                rateLimiter.assertNotLocked(limiterKey);
            }
            catch (AuthException ex)
            {
                auditRecorder.record(LoginType.DELETE, user.getUserId(), user.getEmail(), device,
                        false, ex.getErrorCode());
                throw ex;
            }
            if (!cryptoService.matchesPassword(rawPassword, user.getPassword()))
            {
                int failures = rateLimiter.recordFailure(limiterKey);
                AuthErrorCode failCode = failures >= RateLimiter.PASSWORD_MAX_FAILURES
                        ? AuthErrorCode.AUTH_1010 : AuthErrorCode.AUTH_1001;
                auditRecorder.record(LoginType.DELETE, user.getUserId(), user.getEmail(), device,
                        false, failCode);
                throw new AuthException(failCode);
            }
            rateLimiter.clearFailure(limiterKey);
            return;
        }
        if (!hasFreshOAuthReauth(auth, user) && !hasFreshEmailLogin(auth, user))
        {
            auditRecorder.record(LoginType.DELETE, user.getUserId(), user.getEmail(), device,
                    false, AuthErrorCode.AUTH_1016);
            throw new AuthException(AuthErrorCode.AUTH_1016);
        }
    }

    /** 当前会话是否为近 5 分钟内通过邮箱验证码登录新建（无密码账号同样证明邮箱归属）。 */
    private boolean hasFreshEmailLogin(AuthContext.AuthenticatedUser auth, AppUser user)
    {
        SessionService.SessionInfo info;
        try
        {
            info = sessionService.requireSessionInfo(auth.sid());
        }
        catch (AuthException ex)
        {
            return false;
        }
        if (info.userId() != user.getUserId() || !LOGIN_EMAIL.equalsIgnoreCase(info.loginType()))
        {
            return false;
        }
        Instant createdAt = info.createdAt();
        if (createdAt == null)
        {
            return false;
        }
        Instant now = Instant.now();
        if (createdAt.isAfter(now.plusSeconds(CLOCK_SKEW_SECONDS)))
        {
            return false;
        }
        return Duration.between(createdAt, now).compareTo(OAUTH_REAUTH_WINDOW) <= 0;
    }

    /** 当前会话是否由已绑定渠道（GOOGLE/APPLE）在近 5 分钟内新建。 */
    private boolean hasFreshOAuthReauth(AuthContext.AuthenticatedUser auth, AppUser user)
    {
        SessionService.SessionInfo info;
        try
        {
            info = sessionService.requireSessionInfo(auth.sid());
        }
        catch (AuthException ex)
        {
            return false;
        }
        if (info.userId() != user.getUserId())
        {
            return false;
        }
        String loginType = info.loginType();
        if (!LOGIN_GOOGLE.equals(loginType) && !LOGIN_APPLE.equals(loginType))
        {
            return false;
        }
        Instant createdAt = info.createdAt();
        if (createdAt == null)
        {
            return false;
        }
        Instant now = Instant.now();
        if (createdAt.isAfter(now.plusSeconds(CLOCK_SKEW_SECONDS)))
        {
            return false;
        }
        if (Duration.between(createdAt, now).compareTo(OAUTH_REAUTH_WINDOW) > 0)
        {
            return false;
        }
        List<AppUserOauth> bindings = userOauthMapper.selectByUserId(user.getUserId());
        if (bindings != null)
        {
            for (AppUserOauth binding : bindings)
            {
                if (loginType.equalsIgnoreCase(binding.getProvider()))
                {
                    return true;
                }
            }
        }
        return false;
    }

    private void revokeAppleTokens(long userId, List<AppUserOauth> bindings)
    {
        if (bindings == null)
        {
            return;
        }
        for (AppUserOauth binding : bindings)
        {
            if (!LOGIN_APPLE.equalsIgnoreCase(binding.getProvider()))
            {
                continue;
            }
            String encrypted = binding.getAppleRefreshToken();
            if (encrypted == null || encrypted.isBlank())
            {
                continue;
            }
            String rawToken = decryptAppleToken(encrypted);
            if (rawToken == null || rawToken.isBlank())
            {
                continue;
            }
            boolean revoked;
            try
            {
                revoked = appleTokenClient.revokeWithRetry(rawToken);
            }
            catch (RuntimeException ex)
            {
                log.warn("Apple revoke call failed: userId={}, error={}", userId, ex.getClass().getSimpleName());
                revoked = false;
            }
            if (!revoked)
            {
                log.warn("Apple revoke not completed, deletion continues (retry queue fallback): userId={}", userId);
            }
        }
    }

    private String decryptAppleToken(String encrypted)
    {
        try
        {
            return cryptoService.decrypt(encrypted);
        }
        catch (RuntimeException ex)
        {
            log.warn("Failed to decrypt Apple refresh token: {}", ex.getClass().getSimpleName());
            return null;
        }
    }

    /** 生成注销占位邮箱：{@code deleted+{user_no}@{domain}}，超长时截断域名以保证 ≤191 字符。 */
    static String tombstoneEmail(String originalEmail, String userNo, long userId)
    {
        if (originalEmail == null || originalEmail.isBlank())
        {
            return null;
        }
        String normalized = originalEmail.trim().toLowerCase(Locale.ROOT);
        int at = normalized.lastIndexOf('@');
        String domain = at >= 0 && at + 1 < normalized.length() ? normalized.substring(at + 1) : "";
        if (domain.isBlank())
        {
            domain = FALLBACK_DOMAIN;
        }
        String no = userNo == null || userNo.isBlank()
                ? String.valueOf(userId) : userNo.trim().toLowerCase(Locale.ROOT);
        String prefix = TOMBSTONE_PREFIX + no + "@";
        int maxDomainLength = MAX_EMAIL_LENGTH - prefix.length();
        if (maxDomainLength <= 0)
        {
            return prefix.substring(0, Math.min(prefix.length(), MAX_EMAIL_LENGTH));
        }
        if (domain.length() > maxDomainLength)
        {
            domain = domain.substring(0, maxDomainLength);
        }
        return prefix + domain;
    }

    /** 注销撤回记录的政策版本：用户最近同意版本 → 当前生效版本 → UNKNOWN。 */
    private String resolveConsentVersion(AppUser user)
    {
        String version = user.getPrivacyVersion();
        if (version == null || version.isBlank())
        {
            AppPrivacyPolicy current = privacyPolicyService.getCurrent();
            version = current == null ? null : current.getVersion();
        }
        if (version == null || version.isBlank())
        {
            return UNKNOWN_VERSION;
        }
        return version.length() > MAX_VERSION_LENGTH ? version.substring(0, MAX_VERSION_LENGTH) : version;
    }

    private static String rateLimiterKey(AppUser user)
    {
        String email = user.getEmail();
        return email == null || email.isBlank() ? "uid:" + user.getUserId() : email;
    }

    private static boolean isActive(AppUser user)
    {
        return STATUS_ACTIVE.equals(user.getStatus()) && DEL_FLAG_EXISTS.equals(user.getDelFlag());
    }
}
