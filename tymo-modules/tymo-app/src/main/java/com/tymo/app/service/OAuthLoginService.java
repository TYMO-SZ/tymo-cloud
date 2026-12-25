package com.tymo.app.service;

import java.time.LocalDateTime;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;
import org.springframework.transaction.support.TransactionOperations;
import com.tymo.app.domain.AuthErrorCode;
import com.tymo.app.domain.AuthException;
import com.tymo.app.domain.LoginType;
import com.tymo.app.domain.entity.AppUser;
import com.tymo.app.dto.response.AuthResultVO;
import com.tymo.app.dto.response.AuthTokenVO;
import com.tymo.app.mapper.AppUserMapper;
import com.tymo.app.support.AppleTokenClient;
import com.tymo.app.support.AuditRecorder;
import com.tymo.app.support.DeviceInfo;
import com.tymo.app.support.GoogleTokenVerifier;

/**
 * C 端原生 SDK OAuth 登录（Google Sign-In idToken / Sign in with Apple identityToken）。
 * <p>
 * 与浏览器回调流程不同，原生 SDK 由 App 直接拿到凭证并提交给后端，无 {@code authorize-url}、
 * {@code state}、PKCE 授权码换票与 {@code tymo://} deep link：
 * <ol>
 *   <li>Google：校验 App 提交的 {@code idToken}（JWKS 验签、iss/aud 白名单/exp/可选 nonce、email_verified）；</li>
 *   <li>Apple：校验 App 提交的 {@code identityToken}（JWKS 验签、iss/aud=Bundle ID/exp/可选 nonce），
 *       再用一次性 {@code authorizationCode} 向 Apple 换取 {@code refresh_token} 供注销 revoke 使用；</li>
 *   <li>复用 {@link OAuthAccountMerger} 完成账号归并（(provider, sub) 命中 → 有效邮箱自动绑定 → 新建），
 *       停用/注销账号统一 {@code AUTH-1002} 拒绝；</li>
 *   <li>写最后登录信息与成功审计，创建独立设备会话并签发 Access/Refresh Token。</li>
 * </ol>
 * 失败均写审计且不输出 token 明文；隐私政策未同意不阻断登录，由响应中的 {@code needConsent} 与拦截器门禁处理。
 *
 * @author tymo
 */
@Service
public class OAuthLoginService
{
    private static final Logger log = LoggerFactory.getLogger(OAuthLoginService.class);
    private static final String STATUS_ACTIVE = "0";
    private static final String DEL_FLAG_EXISTS = "0";

    private final GoogleTokenVerifier googleTokenVerifier;
    private final AppleTokenClient appleTokenClient;
    private final OAuthAccountMerger accountMerger;
    private final PrivacyPolicyService privacyPolicyService;
    private final SessionService sessionService;
    private final AppUserMapper userMapper;
    private final AuditRecorder auditRecorder;
    private final TransactionOperations transactionOperations;

    public OAuthLoginService(GoogleTokenVerifier googleTokenVerifier, AppleTokenClient appleTokenClient,
            OAuthAccountMerger accountMerger, PrivacyPolicyService privacyPolicyService,
            SessionService sessionService, AppUserMapper userMapper, AuditRecorder auditRecorder,
            TransactionOperations transactionOperations)
    {
        this.googleTokenVerifier = googleTokenVerifier;
        this.appleTokenClient = appleTokenClient;
        this.accountMerger = accountMerger;
        this.privacyPolicyService = privacyPolicyService;
        this.sessionService = sessionService;
        this.userMapper = userMapper;
        this.auditRecorder = auditRecorder;
        this.transactionOperations = transactionOperations;
    }

    /**
     * Google Sign-In SDK 登录。
     *
     * @param idToken App SDK 返回的 id_token
     * @param nonce   授权时传入的原始 nonce，可为 null
     * @param device  设备信息，可为 null
     * @throws AuthException AUTH-1014 token 校验失败、AUTH-1008 同邮箱绑定冲突、AUTH-1002 账号停用/注销
     */
    public AuthResultVO loginWithGoogle(String idToken, String nonce, DeviceInfo device)
    {
        DeviceInfo safeDevice = device == null ? DeviceInfo.empty() : device;
        GoogleTokenVerifier.GoogleIdentity identity;
        try
        {
            identity = googleTokenVerifier.verifyNativeIdToken(idToken, nonce);
        }
        catch (AuthException ex)
        {
            auditRecorder.record(LoginType.GOOGLE, null, null, safeDevice, false, ex.getErrorCode());
            throw ex;
        }
        AppUser user;
        try
        {
            user = accountMerger.loginWithGoogle(identity);
        }
        catch (AuthException ex)
        {
            auditRecorder.record(LoginType.GOOGLE, null, identity.email(), safeDevice, false,
                    ex.getErrorCode());
            throw ex;
        }
        return completeLogin(user, LoginType.GOOGLE, safeDevice);
    }

    /**
     * Sign in with Apple 原生 SDK 登录。
     *
     * @param identityToken     App SDK 返回的 identityToken
     * @param authorizationCode App SDK 返回的一次性授权码（用于换取 refresh_token）
     * @param fullName          首次授权昵称，可为 null
     * @param nonce             授权时传入的原始 nonce（服务端按约定 SHA-256 后比对），可为 null
     * @param device            设备信息，可为 null
     * @throws AuthException AUTH-1009 授权码失效/撤销、AUTH-1014 token 校验失败、
     *                       AUTH-1008 同邮箱绑定冲突、AUTH-1002 账号停用/注销
     */
    public AuthResultVO loginWithApple(String identityToken, String authorizationCode, String fullName,
            String nonce, DeviceInfo device)
    {
        DeviceInfo safeDevice = device == null ? DeviceInfo.empty() : device;
        AppleTokenClient.AppleIdentity identity;
        try
        {
            identity = appleTokenClient.verifyNativeIdentityToken(identityToken, nonce);
        }
        catch (AuthException ex)
        {
            auditRecorder.record(LoginType.APPLE, null, null, safeDevice, false, ex.getErrorCode());
            throw ex;
        }
        AppleTokenClient.AppleCodeTokens codeTokens;
        try
        {
            codeTokens = appleTokenClient.exchangeNativeCode(authorizationCode, identity.sub());
        }
        catch (AuthException ex)
        {
            auditRecorder.record(LoginType.APPLE, null, identity.email(), safeDevice, false,
                    ex.getErrorCode());
            throw ex;
        }
        AppleTokenClient.AppleIdentity verified = new AppleTokenClient.AppleIdentity(identity.sub(),
                identity.email(), identity.emailVerified(), identity.privateRelay(),
                codeTokens.refreshToken());
        AppUser user;
        try
        {
            user = accountMerger.loginWithApple(verified, fullName);
        }
        catch (AuthException ex)
        {
            auditRecorder.record(LoginType.APPLE, null, identity.email(), safeDevice, false,
                    ex.getErrorCode());
            throw ex;
        }
        return completeLogin(user, LoginType.APPLE, safeDevice);
    }

    /** 停用/注销校验 → DB 事务内更新最后登录信息与成功审计 → 创建独立设备会话。 */
    private AuthResultVO completeLogin(AppUser merged, LoginType loginType, DeviceInfo device)
    {
        AppUser user = merged == null ? null : userMapper.selectByUserId(merged.getUserId());
        if (user == null || !isActive(user))
        {
            Long userId = user == null ? null : user.getUserId();
            String identifier = user == null ? null : user.getEmail();
            auditRecorder.record(loginType, userId, identifier, device, false, AuthErrorCode.AUTH_1002);
            throw new AuthException(AuthErrorCode.AUTH_1002);
        }
        LocalDateTime now = LocalDateTime.now();
        transactionOperations.executeWithoutResult(status -> {
            userMapper.updateLastLogin(user.getUserId(), device.ipaddr(), now);
            auditRecorder.record(loginType, user.getUserId(), user.getEmail(), device, true, null);
        });
        AuthTokenVO tokens = sessionService.createSession(user, loginType, device);
        boolean needConsent = privacyPolicyService.needConsent(user.getPrivacyVersion());
        log.info("App OAuth native login succeeded: userId={}, loginType={}",
                user.getUserId(), loginType.getValue());
        return AuthResultVO.from(tokens, user, needConsent);
    }

    private static boolean isActive(AppUser user)
    {
        return STATUS_ACTIVE.equals(user.getStatus()) && DEL_FLAG_EXISTS.equals(user.getDelFlag());
    }
}
