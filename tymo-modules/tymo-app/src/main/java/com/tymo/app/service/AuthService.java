package com.tymo.app.service;

import java.sql.SQLException;
import java.time.LocalDateTime;
import java.util.Locale;
import java.util.UUID;
import java.util.regex.Pattern;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.dao.DuplicateKeyException;
import org.springframework.stereotype.Service;
import org.springframework.transaction.support.TransactionOperations;
import com.tymo.app.domain.AuthErrorCode;
import com.tymo.app.domain.AuthException;
import com.tymo.app.domain.ConsentAction;
import com.tymo.app.domain.LoginType;
import com.tymo.app.domain.entity.AppPrivacyPolicy;
import com.tymo.app.domain.entity.AppUser;
import com.tymo.app.dto.request.LoginEmailCodeRequest;
import com.tymo.app.dto.response.AuthResultVO;
import com.tymo.app.dto.response.AuthTokenVO;
import com.tymo.app.dto.response.UserVO;
import com.tymo.app.mapper.AppUserMapper;
import com.tymo.app.security.AuthContext;
import com.tymo.app.support.AuditRecorder;
import com.tymo.app.support.DeviceInfo;
import com.tymo.app.support.VerifyCodeMailTemplate;

/**
 * C 端邮箱验证码登录主链路（登录即注册，不提供独立注册与密码登录）。
 * <p>
 * 发码：邮箱格式校验 → 停用/注销拦截 → 黑名单 / 限流 / SES 发信 / 发信日志（{@link EmailCodeService}）；
 * 未注册邮箱同样允许发码，用于首次登录自动建号。
 * 登录：验证码一次性校验 → 邮箱不存在则自动创建
 * {@code app_user(password=NULL, register_source='EMAIL')}（事务内写 REGISTER 审计），
 * 已存在则校验账号状态后直接登录 → 更新 {@code last_login} 与 EMAIL 审计 → 创建独立 {@code sid} 会话。
 * 新账号 {@code privacy_version} 为空，由 {@code needConsent} 触发隐私同意门禁；不阻断登录。
 * <p>
 * 所有失败均写审计，且不输出密码、验证码、令牌明文。
 *
 * @author tymo
 */
@Service
public class AuthService
{
    private static final Logger log = LoggerFactory.getLogger(AuthService.class);
    private static final Pattern EMAIL_PATTERN =
            Pattern.compile("^[A-Za-z0-9._%+\\-]+@[A-Za-z0-9.\\-]+\\.[A-Za-z]{2,}$");
    private static final String REGISTER_SOURCE_EMAIL = "EMAIL";
    private static final String STATUS_ACTIVE = "0";
    private static final String DEL_FLAG_EXISTS = "0";

    private final AppUserMapper userMapper;
    private final EmailCodeService emailCodeService;
    private final PrivacyPolicyService privacyPolicyService;
    private final SessionService sessionService;
    private final AuditRecorder auditRecorder;
    private final TransactionOperations transactionOperations;

    public AuthService(AppUserMapper userMapper, EmailCodeService emailCodeService,
            PrivacyPolicyService privacyPolicyService, SessionService sessionService,
            AuditRecorder auditRecorder, TransactionOperations transactionOperations)
    {
        this.userMapper = userMapper;
        this.emailCodeService = emailCodeService;
        this.privacyPolicyService = privacyPolicyService;
        this.sessionService = sessionService;
        this.auditRecorder = auditRecorder;
        this.transactionOperations = transactionOperations;
    }

    /**
     * 登录发码：未注册邮箱同样允许发送（首次验证码登录时自动注册）；停用/注销账号返回 AUTH-1002；
     * 黑名单 AUTH-1015、限流 AUTH-1005、邮件服务不可用 AUTH-1017 由 {@link EmailCodeService} 统一抛出。
     */
    public EmailCodeService.CodeSendResult sendLoginCode(String rawEmail, DeviceInfo device)
    {
        String email = normalizeEmail(rawEmail);
        AppUser user = userMapper.selectByEmail(email);
        if (user != null && !isActive(user))
        {
            auditRecorder.record(LoginType.EMAIL, user.getUserId(), email, device, false,
                    AuthErrorCode.AUTH_1002);
            throw new AuthException(AuthErrorCode.AUTH_1002);
        }
        try
        {
            return emailCodeService.sendCode(VerifyCodeMailTemplate.Scene.LOGIN_BY_CODE,
                    email, clientIp(device));
        }
        catch (AuthException ex)
        {
            auditRecorder.record(LoginType.EMAIL, user == null ? null : user.getUserId(), email, device,
                    false, ex.getErrorCode());
            throw ex;
        }
    }

    /**
     * 邮箱验证码登录（登录即注册）：验证码一次性校验通过后，
     * 邮箱不存在则自动创建账号（无密码），已存在则校验状态后直接登录。
     * 验证码先校验再建号，错误/过期验证码不会产生幽灵账号。
     */
    public AuthResultVO loginByEmailCode(LoginEmailCodeRequest request, DeviceInfo device)
    {
        if (request == null)
        {
            throw new IllegalArgumentException("login request is required");
        }
        String email = normalizeEmail(request.email());
        AppUser user = userMapper.selectByEmail(email);
        if (user != null && !isActive(user))
        {
            auditRecorder.record(LoginType.EMAIL, user.getUserId(), email, device, false,
                    AuthErrorCode.AUTH_1002);
            throw new AuthException(AuthErrorCode.AUTH_1002);
        }
        try
        {
            emailCodeService.verifyCode(VerifyCodeMailTemplate.Scene.LOGIN_BY_CODE, email, request.code());
        }
        catch (AuthException ex)
        {
            auditRecorder.record(LoginType.EMAIL, user == null ? null : user.getUserId(), email, device,
                    false, ex.getErrorCode());
            throw ex;
        }
        if (user == null)
        {
            user = autoRegisterEmailUser(email, device);
        }
        return finishLogin(user, LoginType.EMAIL, device);
    }

    /**
     * 登录即注册：为新邮箱创建 {@code app_user(password=NULL, register_source='EMAIL')}
     * 并在同一事务写 REGISTER 成功审计。并发下同一邮箱重复插入时，
     * 以唯一约束冲突为信号回查已创建账号继续登录。
     */
    private AppUser autoRegisterEmailUser(String email, DeviceInfo device)
    {
        LocalDateTime now = LocalDateTime.now();
        String ip = clientIp(device);
        AppUser user = newEmailUser(email, ip, now);
        try
        {
            transactionOperations.executeWithoutResult(status -> {
                userMapper.insert(user);
                auditRecorder.record(LoginType.REGISTER, user.getUserId(), email, device, true, null);
            });
        }
        catch (RuntimeException ex)
        {
            if (ex instanceof AuthException authException)
            {
                auditRecorder.record(LoginType.REGISTER, email, device, false, authException.getErrorCode());
                throw authException;
            }
            if (isDuplicateKey(ex))
            {
                AppUser existing = userMapper.selectByEmail(email);
                if (existing == null)
                {
                    throw ex;
                }
                if (!isActive(existing))
                {
                    auditRecorder.record(LoginType.REGISTER, existing.getUserId(), email, device, false,
                            AuthErrorCode.AUTH_1002);
                    throw new AuthException(AuthErrorCode.AUTH_1002);
                }
                return existing;
            }
            throw ex;
        }
        log.info("App user registered by email-code login: userId={}, registerSource={}",
                user.getUserId(), user.getRegisterSource());
        return user;
    }

    /** 单设备登出：仅吊销当前 sid 会话与当前访问令牌 jti，并写 app_auth_log(LOGOUT,0)。 */
    public void logout(AuthContext.AuthenticatedUser auth, DeviceInfo device)
    {
        if (auth == null)
        {
            throw new AuthException(AuthErrorCode.AUTH_1016);
        }
        sessionService.revokeDevice(auth.userId(), auth.sid(), auth.jti());
        AppUser user = userMapper.selectByUserId(auth.userId());
        transactionOperations.executeWithoutResult(status ->
                auditRecorder.record(LoginType.LOGOUT, auth.userId(),
                        user == null ? null : user.getEmail(), device, true, null));
        log.info("App user logged out: userId={}, sid={}", auth.userId(), auth.sid());
    }

    /**
     * 踢出当前用户名下的指定设备（T19）：校验归属后仅清理该设备会话、拉黑其访问令牌 jti，
     * 并写 {@code app_auth_log(LOGOUT, 0/1)}；跨用户或非法 {@code sid} 返回 {@code AUTH-1006}。
     */
    public void kickDevice(AuthContext.AuthenticatedUser auth, String targetSid, DeviceInfo device)
    {
        if (auth == null)
        {
            throw new AuthException(AuthErrorCode.AUTH_1016);
        }
        AppUser user = userMapper.selectByUserId(auth.userId());
        String identifier = user == null ? null : user.getEmail();
        try
        {
            sessionService.kickSession(auth.userId(), targetSid);
        }
        catch (AuthException ex)
        {
            transactionOperations.executeWithoutResult(status ->
                    auditRecorder.record(LoginType.LOGOUT, auth.userId(), identifier, device, false,
                            ex.getErrorCode()));
            throw ex;
        }
        transactionOperations.executeWithoutResult(status ->
                auditRecorder.record(LoginType.LOGOUT, auth.userId(), identifier, device, true, null));
        log.info("App device kicked: userId={}, targetSid={}", auth.userId(), targetSid);
    }

    /** 获取用户资料与隐私政策同意状态；停用/注销账号返回 AUTH-1002。 */
    public UserVO me(long userId)
    {
        AppUser user = userMapper.selectByUserId(userId);
        if (user == null || !isActive(user))
        {
            throw new AuthException(AuthErrorCode.AUTH_1002);
        }
        return UserVO.from(user, privacyPolicyService.needConsent(user.getPrivacyVersion()));
    }

    /** DB 事务内更新最后登录信息与成功审计，提交后创建独立设备会话。 */
    private AuthResultVO finishLogin(AppUser user, LoginType loginType, DeviceInfo device)
    {
        LocalDateTime now = LocalDateTime.now();
        String ip = clientIp(device);
        transactionOperations.executeWithoutResult(status -> {
            userMapper.updateLastLogin(user.getUserId(), ip, now);
            auditRecorder.record(loginType, user.getUserId(), user.getEmail(), device, true, null);
        });
        AuthTokenVO tokens = sessionService.createSession(user, loginType, device);
        boolean needConsent = privacyPolicyService.needConsent(user.getPrivacyVersion());
        log.info("App user logged in: userId={}, loginType={}", user.getUserId(), loginType.getValue());
        return AuthResultVO.from(tokens, user, needConsent);
    }

    private static boolean isActive(AppUser user)
    {
        return STATUS_ACTIVE.equals(user.getStatus()) && DEL_FLAG_EXISTS.equals(user.getDelFlag());
    }

    private static String clientIp(DeviceInfo device)
    {
        return device == null ? null : device.ipaddr();
    }

    private AppUser newEmailUser(String email, String ip, LocalDateTime now)
    {
        AppUser user = new AppUser();
        user.setUserNo(UUID.randomUUID().toString().replace("-", ""));
        user.setEmail(email);
        user.setPassword(null);
        user.setRegisterSource(REGISTER_SOURCE_EMAIL);
        user.setStatus(STATUS_ACTIVE);
        user.setDelFlag(DEL_FLAG_EXISTS);
        user.setLastLoginIp(ip);
        user.setLastLoginTime(now);
        user.setCreateBy("APP");
        return user;
    }

    private static String normalizeEmail(String raw)
    {
        if (raw == null || raw.isBlank())
        {
            throw new IllegalArgumentException("email is required");
        }
        String email = raw.trim().toLowerCase(Locale.ROOT);
        if (email.length() > 191 || !EMAIL_PATTERN.matcher(email).matches())
        {
            throw new IllegalArgumentException("invalid email format");
        }
        return email;
    }

    private static boolean isDuplicateKey(Throwable ex)
    {
        for (Throwable current = ex; current != null; current = current.getCause())
        {
            if (current instanceof DuplicateKeyException)
            {
                return true;
            }
            if (current instanceof SQLException sqlException && "23505".equals(sqlException.getSQLState()))
            {
                return true;
            }
            if (current.getCause() == current)
            {
                break;
            }
        }
        return false;
    }
}
