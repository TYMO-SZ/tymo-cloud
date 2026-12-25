package com.tymo.app.service;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;
import com.tymo.app.domain.AuthErrorCode;
import com.tymo.app.domain.AuthException;
import com.tymo.app.domain.entity.AppPrivacyPolicy;
import com.tymo.app.mapper.AppPrivacyPolicyMapper;

/**
 * 隐私政策版本读取与校验。
 * <p>
 * 当前版本由数据库 {@code app_privacy_policy.is_current='1'} 唯一确定，不硬编码；
 * 未配置当前版本时拒绝注册/同意并返回 {@code AUTH-1003}，避免在无同意依据的情况下创建账号。
 * <p>
 * 命中当前版本后在进程内缓存 5 分钟（不缓存"无当前版本"，避免配置补齐后长时间误拒）；
 * 版本切换或应急处置可调用 {@link #evictCache()} 立即失效。
 *
 * @author tymo
 */
@Service
public class PrivacyPolicyService
{
    private static final Logger log = LoggerFactory.getLogger(PrivacyPolicyService.class);

    /** 当前版本缓存时长：5 分钟。 */
    public static final long DEFAULT_CACHE_TTL_MILLIS = 5 * 60 * 1000L;

    private final AppPrivacyPolicyMapper policyMapper;
    private final long cacheTtlMillis;

    private volatile CachedPolicy cache;

    @org.springframework.beans.factory.annotation.Autowired
    public PrivacyPolicyService(AppPrivacyPolicyMapper policyMapper)
    {
        this(policyMapper, DEFAULT_CACHE_TTL_MILLIS);
    }

    /** 测试可注入较短 TTL 或 0（禁用缓存）。 */
    public PrivacyPolicyService(AppPrivacyPolicyMapper policyMapper, long cacheTtlMillis)
    {
        this.policyMapper = policyMapper;
        this.cacheTtlMillis = Math.max(0L, cacheTtlMillis);
    }

    /** 读取当前生效版本，无记录时返回 null。 */
    public AppPrivacyPolicy getCurrent()
    {
        if (cacheTtlMillis <= 0L)
        {
            return policyMapper.selectCurrent();
        }
        long now = System.currentTimeMillis();
        CachedPolicy snapshot = cache;
        if (snapshot != null && snapshot.expiresAtMillis() > now)
        {
            return snapshot.policy();
        }
        AppPrivacyPolicy current = policyMapper.selectCurrent();
        if (current != null && current.getVersion() != null && !current.getVersion().isBlank())
        {
            cache = new CachedPolicy(current, now + cacheTtlMillis);
        }
        return current;
    }

    /** 清除当前版本缓存（版本切换或部署后立即生效）。 */
    public void evictCache()
    {
        cache = null;
    }

    /**
     * 校验客户端提交的版本号是否与当前生效版本一致。
     *
     * @param submittedVersion 客户端同意的政策版本
     * @return 当前生效版本
     * @throws AuthException 未配置当前版本或版本不一致时抛 AUTH-1003
     */
    public AppPrivacyPolicy requireCurrent(String submittedVersion)
    {
        AppPrivacyPolicy current = getCurrent();
        if (current == null || current.getVersion() == null || current.getVersion().isBlank())
        {
            log.error("No current app_privacy_policy configured; registration/consent must be blocked");
            throw new AuthException(AuthErrorCode.AUTH_1003);
        }
        if (submittedVersion == null || !current.getVersion().equals(submittedVersion.trim()))
        {
            throw new AuthException(AuthErrorCode.AUTH_1003);
        }
        return current;
    }

    /**
     * 判断用户已同意版本是否落后于当前版本。
     * <p>
     * 未配置当前版本时返回 false，避免在政策数据缺失时把所有存量用户锁死（注册/同意接口仍会拒绝）。
     *
     * @param userVersion 用户最近同意版本，可为 null
     * @return true 表示需要重新同意
     */
    public boolean needConsent(String userVersion)
    {
        AppPrivacyPolicy current = getCurrent();
        if (current == null || current.getVersion() == null || current.getVersion().isBlank())
        {
            return false;
        }
        return !current.getVersion().equals(userVersion);
    }

    private record CachedPolicy(AppPrivacyPolicy policy, long expiresAtMillis)
    {
    }
}
