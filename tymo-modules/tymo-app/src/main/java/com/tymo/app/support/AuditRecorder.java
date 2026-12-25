package com.tymo.app.support;

import java.util.Locale;
import java.util.regex.Pattern;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;
import com.tymo.app.domain.AuthErrorCode;
import com.tymo.app.domain.ConsentAction;
import com.tymo.app.domain.LoginType;
import com.tymo.app.domain.entity.AppAuthLog;
import com.tymo.app.domain.entity.AppConsentLog;
import com.tymo.app.mapper.AppAuthLogMapper;
import com.tymo.app.mapper.AppConsentLogMapper;

/**
 * 认证与合规审计统一写入口。
 * 所有 app_auth_log / app_consent_log 的 INSERT 必须经此组件，禁止业务代码零散手写。
 * 敏感信息防护：
 * - fail_reason 仅接受 AuthErrorCode 枚举，从源头杜绝密码/验证码明文落库；
 * - identifier 仅允许邮箱或第三方 sub 字符集，含异常字符（如表单串、密码）统一替换为 [REDACTED]；
 * - 审计写入失败仅记 error 日志，不阻断主认证流程，日志不输出 identifier 等 PII。
 */
@Component
public class AuditRecorder
{
    private static final Logger log = LoggerFactory.getLogger(AuditRecorder.class);

    /** 邮箱与第三方 sub 允许的字符：字母、数字、点、下划线、@、+、连字符 */
    private static final Pattern IDENTIFIER_PATTERN = Pattern.compile("[a-z0-9._@+\\-]+");
    private static final String REDACTED = "[REDACTED]";
    private static final String STATUS_SUCCESS = "0";
    private static final String STATUS_FAILURE = "1";

    private final AppAuthLogMapper authLogMapper;
    private final AppConsentLogMapper consentLogMapper;

    public AuditRecorder(AppAuthLogMapper authLogMapper, AppConsentLogMapper consentLogMapper)
    {
        this.authLogMapper = authLogMapper;
        this.consentLogMapper = consentLogMapper;
    }

    /**
     * 记录认证动作（失败时 userId 通常为空）
     *
     * @param loginType  动作/渠道
     * @param identifier 邮箱或第三方 sub
     * @param device     设备信息，可为 null
     * @param success    是否成功
     * @param failReason 失败错误码，成功时必须传 null
     */
    public void record(LoginType loginType, String identifier, DeviceInfo device,
                       boolean success, AuthErrorCode failReason)
    {
        record(loginType, null, identifier, device, success, failReason);
    }

    /**
     * 记录认证动作（带 userId）
     *
     * @param loginType  动作/渠道
     * @param userId     App用户ID，失败时可为 null
     * @param identifier 邮箱或第三方 sub
     * @param device     设备信息，可为 null
     * @param success    是否成功
     * @param failReason 失败错误码，成功时必须传 null
     */
    public void record(LoginType loginType, Long userId, String identifier, DeviceInfo device,
                       boolean success, AuthErrorCode failReason)
    {
        AppAuthLog authLog = new AppAuthLog();
        authLog.setUserId(userId);
        authLog.setLoginType(loginType.getValue());
        authLog.setIdentifier(sanitizeIdentifier(identifier));
        if (device != null)
        {
            authLog.setDeviceOs(truncate(device.deviceOs(), 16));
            authLog.setDeviceModel(truncate(device.deviceModel(), 128));
            authLog.setAppVersion(truncate(device.appVersion(), 32));
            authLog.setIpaddr(truncate(device.ipaddr(), 64));
        }
        authLog.setStatus(success ? STATUS_SUCCESS : STATUS_FAILURE);
        authLog.setFailReason(success || failReason == null ? null : failReason.getCode());

        try
        {
            authLogMapper.insert(authLog);
        }
        catch (RuntimeException e)
        {
            log.error("Audit log insert failed: loginType={}, status={}", authLog.getLoginType(), authLog.getStatus(), e);
        }
    }

    /**
     * 记录隐私政策同意/撤回
     *
     * @param userId        App用户ID
     * @param policyVersion 政策版本号
     * @param action        AGREE / WITHDRAW
     * @param device        设备信息，仅取 ipaddr；可为 null
     */
    public void recordConsent(Long userId, String policyVersion, ConsentAction action, DeviceInfo device)
    {
        AppConsentLog consentLog = new AppConsentLog();
        consentLog.setUserId(userId);
        consentLog.setPolicyVersion(truncate(policyVersion, 32));
        consentLog.setAction(action.getValue());
        if (device != null)
        {
            consentLog.setIpaddr(truncate(device.ipaddr(), 64));
        }

        try
        {
            consentLogMapper.insert(consentLog);
        }
        catch (RuntimeException e)
        {
            log.error("Consent log insert failed: action={}", consentLog.getAction(), e);
        }
    }

    private static String sanitizeIdentifier(String raw)
    {
        if (raw == null)
        {
            return null;
        }
        String normalized = raw.trim().toLowerCase(Locale.ROOT);
        if (normalized.isEmpty())
        {
            return null;
        }
        if (normalized.length() > 191)
        {
            normalized = normalized.substring(0, 191);
        }
        return IDENTIFIER_PATTERN.matcher(normalized).matches() ? normalized : REDACTED;
    }

    private static String truncate(String value, int maxLength)
    {
        if (value == null)
        {
            return null;
        }
        String trimmed = value.trim();
        return trimmed.length() > maxLength ? trimmed.substring(0, maxLength) : trimmed;
    }
}
