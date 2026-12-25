package com.tymo.app.service;

import java.time.LocalDateTime;
import java.util.Locale;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;
import org.springframework.transaction.support.TransactionOperations;
import com.tymo.app.domain.AuthErrorCode;
import com.tymo.app.domain.AuthException;
import com.tymo.app.domain.ConsentAction;
import com.tymo.app.domain.entity.AppPrivacyPolicy;
import com.tymo.app.domain.entity.AppUser;
import com.tymo.app.dto.request.ConsentRequest;
import com.tymo.app.dto.response.ConsentResultVO;
import com.tymo.app.mapper.AppUserMapper;
import com.tymo.app.security.AuthContext;
import com.tymo.app.security.ConsentChecker;
import com.tymo.app.support.AuditRecorder;
import com.tymo.app.support.DeviceInfo;

/**
 * 隐私政策同意与撤回服务，并作为生产 {@link ConsentChecker} 接入 {@code AuthInterceptor} 门禁。
 * <p>
 * 语义：
 * <ul>
 *   <li><b>needConsent</b>：读取用户 {@code app_user.privacy_version} 与当前生效版本
 *       （{@code app_privacy_policy.is_current='1'}，5 分钟缓存）比对，不一致或为空即需重新同意，
 *       此时拦截器仅放行 {@code /consent}、{@code /logout}、{@code /account/delete}。</li>
 *   <li><b>AGREE</b>：必须提交当前生效版本，事务内更新 {@code app_user.privacy_version/privacy_agreed_at}
 *       并写 {@code app_consent_log(AGREE)}。</li>
 *   <li><b>WITHDRAW</b>：不依赖当前政策是否已配置（合规上撤回必须随时可用），事务内清空
 *       {@code app_user.privacy_version/privacy_agreed_at} 并写 {@code app_consent_log(WITHDRAW)}；
 *       清空后该用户所有设备的非必要数据处理接口立即被 needConsent 门禁拦截。</li>
 * </ul>
 * 所有失败均不输出密码、令牌等敏感信息。
 *
 * @author tymo
 */
@Service
public class ConsentService implements ConsentChecker
{
    private static final Logger log = LoggerFactory.getLogger(ConsentService.class);
    private static final String STATUS_ACTIVE = "0";
    private static final String DEL_FLAG_EXISTS = "0";
    private static final String UPDATE_BY_APP = "APP";
    private static final int MAX_VERSION_LENGTH = 32;
    private static final String UNKNOWN_VERSION = "UNKNOWN";

    private final AppUserMapper userMapper;
    private final PrivacyPolicyService privacyPolicyService;
    private final AuditRecorder auditRecorder;
    private final TransactionOperations transactionOperations;

    public ConsentService(AppUserMapper userMapper, PrivacyPolicyService privacyPolicyService,
            AuditRecorder auditRecorder, TransactionOperations transactionOperations)
    {
        this.userMapper = userMapper;
        this.privacyPolicyService = privacyPolicyService;
        this.auditRecorder = auditRecorder;
        this.transactionOperations = transactionOperations;
    }

    /**
     * 门禁判定：用户最近同意版本与当前生效政策版本不一致时需要重新同意。
     * 用户不存在时返回 false（由业务层按 AUTH-1002 处理）。
     */
    @Override
    public boolean needConsent(long userId)
    {
        AppUser user = userMapper.selectByUserId(userId);
        if (user == null)
        {
            return false;
        }
        return privacyPolicyService.needConsent(user.getPrivacyVersion());
    }

    /**
     * 同意或撤回当前隐私政策（需已通过 JWT 鉴权，{@code /consent} 在 needConsent 门禁中放行）。
     *
     * @throws AuthException AUTH-1016 未鉴权、AUTH-1002 账号不存在/停用/注销、AUTH-1003 版本不匹配或未配置当前政策
     */
    public ConsentResultVO consent(AuthContext.AuthenticatedUser auth, ConsentRequest request, DeviceInfo device)
    {
        if (auth == null)
        {
            throw new AuthException(AuthErrorCode.AUTH_1016);
        }
        if (request == null)
        {
            throw new IllegalArgumentException("consent request is required");
        }
        ConsentAction action = parseAction(request.action());
        AppUser user = userMapper.selectByUserId(auth.userId());
        if (user == null || !isActive(user))
        {
            throw new AuthException(AuthErrorCode.AUTH_1002);
        }
        if (action == ConsentAction.AGREE)
        {
            return agree(user, request.policyVersion(), device);
        }
        return withdraw(user, request.policyVersion(), device);
    }

    private ConsentResultVO agree(AppUser user, String submittedVersion, DeviceInfo device)
    {
        AppPrivacyPolicy current = privacyPolicyService.requireCurrent(trimVersion(submittedVersion));
        String version = current.getVersion();
        LocalDateTime agreedAt = LocalDateTime.now();
        transactionOperations.executeWithoutResult(status -> {
            userMapper.updatePrivacyConsent(user.getUserId(), version, agreedAt, UPDATE_BY_APP);
            auditRecorder.recordConsent(user.getUserId(), version, ConsentAction.AGREE, device);
        });
        log.info("Privacy policy agreed: userId={}, version={}", user.getUserId(), version);
        return new ConsentResultVO(version, agreedAt);
    }

    private ConsentResultVO withdraw(AppUser user, String submittedVersion, DeviceInfo device)
    {
        String version = resolveWithdrawVersion(user, submittedVersion);
        transactionOperations.executeWithoutResult(status -> {
            // 清空版本与同意时间：所有设备的非必要数据处理接口立即被门禁拦截，直至重新同意
            userMapper.updatePrivacyConsent(user.getUserId(), null, null, UPDATE_BY_APP);
            auditRecorder.recordConsent(user.getUserId(), version, ConsentAction.WITHDRAW, device);
        });
        log.info("Privacy policy withdrawn: userId={}, version={}", user.getUserId(), version);
        return new ConsentResultVO(null, null);
    }

    /** 撤回记录的版本：优先客户端提交，其次用户最近同意版本，最后当前生效版本，均无则 UNKNOWN。 */
    private String resolveWithdrawVersion(AppUser user, String submittedVersion)
    {
        String version = trimVersion(submittedVersion);
        if (version == null || version.isBlank())
        {
            version = user.getPrivacyVersion();
        }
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

    private static String trimVersion(String raw)
    {
        if (raw == null)
        {
            return null;
        }
        String trimmed = raw.trim();
        if (trimmed.length() > MAX_VERSION_LENGTH)
        {
            throw new IllegalArgumentException("policyVersion is too long");
        }
        return trimmed;
    }

    private static ConsentAction parseAction(String raw)
    {
        if (raw == null)
        {
            throw new IllegalArgumentException("action is required");
        }
        try
        {
            return ConsentAction.valueOf(raw.trim().toUpperCase(Locale.ROOT));
        }
        catch (IllegalArgumentException ex)
        {
            throw new IllegalArgumentException("invalid consent action");
        }
    }

    private static boolean isActive(AppUser user)
    {
        return STATUS_ACTIVE.equals(user.getStatus()) && DEL_FLAG_EXISTS.equals(user.getDelFlag());
    }
}
