package com.tymo.app.service;

import java.sql.SQLException;
import java.time.LocalDateTime;
import java.util.List;
import java.util.Locale;
import java.util.UUID;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.dao.DuplicateKeyException;
import org.springframework.stereotype.Service;
import org.springframework.transaction.support.TransactionOperations;
import com.tymo.app.domain.AuthErrorCode;
import com.tymo.app.domain.AuthException;
import com.tymo.app.domain.entity.AppUser;
import com.tymo.app.domain.entity.AppUserOauth;
import com.tymo.app.mapper.AppUserMapper;
import com.tymo.app.mapper.AppUserOauthMapper;
import com.tymo.app.security.CryptoService;
import com.tymo.app.support.AppleTokenClient;
import com.tymo.app.support.GoogleTokenVerifier;

/**
 * OAuth 身份归并（T15 Google、T16 Apple）。
 * <p>
 * 归并顺序（对应设计文档 2.1）：
 * <ol>
 *   <li>按 {@code (provider, provider_user_id)} 命中 {@code app_user_oauth} → 直接登录，
 *       {@code provider_email} 变化时同步刷新；Apple 渠道同时用最新 refresh_token 覆盖加密存储；</li>
 *   <li>未命中但已验证的第三方邮箱命中有效 {@code app_user} → 检查同渠道是否已绑定其他 sub，
 *       已绑定则冲突 {@code AUTH-1008}；否则自动写入绑定并合并账号；</li>
 *   <li>都未命中 → 新建 {@code app_user}（{@code password=NULL}、{@code register_source=provider}、
 *       {@code user_no} UUID 无横杠）+ 写入 {@code app_user_oauth}。</li>
 * </ol>
 * <b>Apple 私有中继邮箱</b>（{@code @privaterelay.appleid.com} 或 {@code is_private_email=true}）
 * 以及未认证邮箱仅作为 OAuth 标识保存在 {@code app_user_oauth.provider_email}，
 * 不得自动匹配已有账号、也不得写入 {@code app_user.email} 新建邮箱账号（该场景下 {@code app_user.email=NULL}）。
 * <p>
 * 邮箱命中但账号停用/注销时不建立绑定，原样返回该用户由 {@code OAuthLoginService} 以 {@code AUTH_1002} 拒绝。
 * Apple 首次授权获取的 {@code refresh_token} 经 {@code AES-256-GCM} 加密后落
 * {@code app_user_oauth.apple_refresh_token}，明文不落库、不落日志。
 * 整个归并在 DB 事务内完成；并发首登触发唯一键冲突时回滚并重查归并一次。
 *
 * @author tymo
 */
@Service
public class OAuthAccountMerger
{
    private static final Logger log = LoggerFactory.getLogger(OAuthAccountMerger.class);

    private static final String PROVIDER_GOOGLE = GoogleTokenVerifier.PROVIDER_NAME;
    private static final String PROVIDER_APPLE = AppleTokenClient.PROVIDER_NAME;
    private static final String STATUS_ACTIVE = "0";
    private static final String DEL_FLAG_EXISTS = "0";
    private static final String CREATE_BY = "APP";
    /** app_user_oauth.apple_refresh_token 列长度上限（varchar(500)） */
    private static final int MAX_ENCRYPTED_TOKEN_LENGTH = 500;
    private static final int MAX_NICKNAME_LENGTH = 64;

    private final CryptoService cryptoService;
    private final AppUserMapper userMapper;
    private final AppUserOauthMapper userOauthMapper;
    private final TransactionOperations transactionOperations;

    public OAuthAccountMerger(CryptoService cryptoService, AppUserMapper userMapper,
            AppUserOauthMapper userOauthMapper, TransactionOperations transactionOperations)
    {
        this.cryptoService = cryptoService;
        this.userMapper = userMapper;
        this.userOauthMapper = userOauthMapper;
        this.transactionOperations = transactionOperations;
    }

    /**
     * 原生 Google SDK 登录：使用已验签的 Google 身份按同一归并规则落库/登录。
     *
     * @param google 已通过 JWKS 验签的 Google 身份
     * @return 归并后的 C 端用户（停用/注销账号原样返回由上层以 AUTH-1002 拒绝）
     */
    public AppUser loginWithGoogle(GoogleTokenVerifier.GoogleIdentity google)
    {
        if (google == null || isBlank(google.sub()))
        {
            throw new AuthException(AuthErrorCode.AUTH_1014);
        }
        Identity identity = new Identity(PROVIDER_GOOGLE, google.sub(), normalize(google.email()),
                google.name(), google.picture(), null, false);
        return mergeWithRetry(identity);
    }

    /**
     * 原生 Apple SDK 登录：使用已验签的 Apple 身份 + 授权码换到的 refresh_token 按同一归并规则落库/登录。
     * 首次登录昵称由 App 传入（Apple 仅在首次授权时返回 fullName）；中继/未认证邮箱不参与邮箱自动绑定。
     *
     * @param apple    已验签并能提供最新 refresh_token 的 Apple 身份
     * @param fullName App 传入的首次授权昵称，可为 null
     * @return 归并后的 C 端用户
     */
    public AppUser loginWithApple(AppleTokenClient.AppleIdentity apple, String fullName)
    {
        if (apple == null || isBlank(apple.sub()))
        {
            throw new AuthException(AuthErrorCode.AUTH_1014);
        }
        Identity identity = new Identity(PROVIDER_APPLE, apple.sub(), normalize(apple.email()),
                cleanNickname(fullName), null, apple.refreshToken(),
                !apple.emailVerified() || apple.privateRelay());
        return mergeWithRetry(identity);
    }

    private static String cleanNickname(String raw)
    {
        if (raw == null)
        {
            return null;
        }
        String trimmed = raw.trim();
        if (trimmed.isEmpty())
        {
            return null;
        }
        return trimmed.length() <= MAX_NICKNAME_LENGTH ? trimmed : trimmed.substring(0, MAX_NICKNAME_LENGTH);
    }

    private static boolean isBlank(String value)
    {
        return value == null || value.isBlank();
    }

    private AppUser mergeWithRetry(Identity identity)
    {
        try
        {
            return transactionOperations.execute(status -> merge(identity));
        }
        catch (RuntimeException ex)
        {
            if (!isDuplicateKey(ex))
            {
                throw ex;
            }
            log.warn("Concurrent OAuth first-login detected for provider={}, retrying merge once",
                    identity.provider());
            try
            {
                return transactionOperations.execute(status -> merge(identity));
            }
            catch (RuntimeException retryEx)
            {
                if (isDuplicateKey(retryEx))
                {
                    AppUserOauth existing =
                            userOauthMapper.selectByProviderAndSub(identity.provider(), identity.sub());
                    if (existing != null)
                    {
                        AppUser user = userMapper.selectByUserId(existing.getUserId());
                        if (user != null)
                        {
                            return user;
                        }
                    }
                }
                throw retryEx;
            }
        }
    }

    private AppUser merge(Identity identity)
    {
        String provider = identity.provider();
        String sub = identity.sub();
        LocalDateTime now = LocalDateTime.now();

        AppUserOauth existing = userOauthMapper.selectByProviderAndSub(provider, sub);
        if (existing != null)
        {
            AppUser user = userMapper.selectByUserId(existing.getUserId());
            if (user == null)
            {
                throw new AuthException(AuthErrorCode.AUTH_1014);
            }
            if (identity.email() != null && !identity.email().equals(normalize(existing.getProviderEmail())))
            {
                userOauthMapper.updateProviderEmail(existing.getId(), identity.email(), CREATE_BY, now);
            }
            refreshAppleTokenIfNeeded(existing, identity, now);
            return user;
        }

        // Apple 中继邮箱 / 未认证邮箱不得自动匹配已有账号，也不得写入 app_user.email
        String accountEmail = identity.accountEmail();
        AppUser byEmail = accountEmail == null ? null : userMapper.selectByEmail(accountEmail);
        if (byEmail != null)
        {
            if (!isActive(byEmail))
            {
                // 停用/注销账号不得建立新绑定，交由 OAuthLoginService 统一以 AUTH_1002 拒绝
                return byEmail;
            }
            List<AppUserOauth> bindings = userOauthMapper.selectByUserId(byEmail.getUserId());
            if (bindings != null)
            {
                for (AppUserOauth binding : bindings)
                {
                    if (provider.equalsIgnoreCase(binding.getProvider())
                            && !sub.equals(binding.getProviderUserId()))
                    {
                        log.warn("OAuth conflict: email already bound to another {} sub, userId={}",
                                provider, byEmail.getUserId());
                        throw new AuthException(AuthErrorCode.AUTH_1008);
                    }
                }
            }
            insertBinding(byEmail.getUserId(), identity, now);
            log.info("{} account auto-bound to existing app user: userId={}", provider, byEmail.getUserId());
            return byEmail;
        }

        AppUser created = createUser(identity, accountEmail);
        insertBinding(created.getUserId(), identity, now);
        log.info("{} account created new app user: userId={}", provider, created.getUserId());
        return created;
    }

    private AppUser createUser(Identity identity, String accountEmail)
    {
        AppUser user = new AppUser();
        user.setUserNo(UUID.randomUUID().toString().replace("-", ""));
        // Apple 中继邮箱/未认证邮箱场景下不写 app_user.email（保持 NULL）
        user.setEmail(accountEmail);
        // OAuth-only 账号不设置密码，邮箱密码登录将返回 AUTH-1011
        user.setPassword(null);
        user.setNickName(identity.name());
        user.setAvatarUrl(identity.picture());
        user.setRegisterSource(identity.provider());
        user.setStatus(STATUS_ACTIVE);
        user.setDelFlag(DEL_FLAG_EXISTS);
        user.setCreateBy(CREATE_BY);
        userMapper.insert(user);
        return user;
    }

    private void insertBinding(Long userId, Identity identity, LocalDateTime now)
    {
        AppUserOauth binding = new AppUserOauth();
        binding.setUserId(userId);
        binding.setProvider(identity.provider());
        binding.setProviderUserId(identity.sub());
        // provider_email 保留第三方原样标识（Apple 可能为私有中继地址）
        binding.setProviderEmail(identity.email());
        binding.setAppleRefreshToken(encryptAppleRefreshToken(identity));
        binding.setBindTime(now);
        binding.setCreateBy(CREATE_BY);
        userOauthMapper.insert(binding);
    }

    /** 已绑定用户再次 Apple 登录时，用最新 refresh_token 覆盖密文（空值不覆盖旧值）。 */
    private void refreshAppleTokenIfNeeded(AppUserOauth existing, Identity identity, LocalDateTime now)
    {
        String encrypted = encryptAppleRefreshToken(identity);
        if (encrypted != null && !encrypted.equals(existing.getAppleRefreshToken()))
        {
            userOauthMapper.updateAppleRefreshToken(existing.getId(), encrypted, CREATE_BY, now);
        }
    }

    /** Apple refresh_token 经 AES-256-GCM 加密后存储；非 Apple 或无 refresh_token 返回 null。 */
    private String encryptAppleRefreshToken(Identity identity)
    {
        if (!PROVIDER_APPLE.equals(identity.provider()) || identity.refreshToken() == null
                || identity.refreshToken().isBlank())
        {
            return null;
        }
        String encrypted = cryptoService.encrypt(identity.refreshToken());
        if (encrypted == null || encrypted.length() > MAX_ENCRYPTED_TOKEN_LENGTH)
        {
            // 超出列长度的密文不得截断入库（截断即无法解密），直接拒绝本次绑定
            log.warn("Encrypted Apple refresh token exceeds column limit");
            throw new AuthException(AuthErrorCode.AUTH_1014);
        }
        return encrypted;
    }

    private static boolean isActive(AppUser user)
    {
        return STATUS_ACTIVE.equals(user.getStatus()) && DEL_FLAG_EXISTS.equals(user.getDelFlag());
    }

    private static String normalize(String value)
    {
        return value == null ? null : value.trim().toLowerCase(Locale.ROOT);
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

    /**
     * 归一化后的第三方身份。
     *
     * @param provider      GOOGLE / APPLE
     * @param sub           第三方唯一标识
     * @param email         第三方返回邮箱（已小写化，可能为空或中继地址）
     * @param name          昵称（Google 提供）
     * @param picture       头像（Google 提供）
     * @param refreshToken  Apple refresh_token 明文（仅 Apple）
     * @param relayOrUnverified 中继邮箱或邮箱未认证：禁止自动匹配/写入 app_user.email
     */
    private record Identity(String provider, String sub, String email, String name, String picture,
            String refreshToken, boolean relayOrUnverified)
    {
        String accountEmail()
        {
            return relayOrUnverified ? null : email;
        }

        @Override
        public String toString()
        {
            return "Identity{provider='" + provider + "', sub='" + sub + "'}";
        }
    }
}
