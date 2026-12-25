package com.tymo.app.security;

/**
 * 隐私政策同意状态判定扩展点。
 * <p>
 * T07 阶段未提供实现 Bean 时，{@link AuthInterceptor} 默认视为无需同意（仅用于 CP2 安全内核单测）；
 * T17 接入 {@code app_privacy_policy} 当前版本与 {@code app_user.privacy_version} 比对后注册实现 Bean，
 * 正式启用 {@code needConsent} 门禁。生产上线前必须完成 T17。
 *
 * @author tymo
 */
@FunctionalInterface
public interface ConsentChecker
{
    boolean needConsent(long userId);
}
