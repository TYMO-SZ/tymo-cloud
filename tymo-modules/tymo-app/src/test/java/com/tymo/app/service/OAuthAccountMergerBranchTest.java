package com.tymo.app.service;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

import java.sql.SQLException;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.dao.DuplicateKeyException;
import org.springframework.transaction.support.SimpleTransactionStatus;
import org.springframework.transaction.support.TransactionCallback;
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
 * T20 覆盖率：身份归并（OAuthAccountMerger）原生入口全分支——空身份拒绝、重试冲突、
 * Apple refresh_token 加密边界、中继/未认证邮箱与同邮箱绑定冲突路径。
 *
 * @author tymo
 */
class OAuthAccountMergerBranchTest
{
    private CryptoService crypto;
    private AppUserMapper userMapper;
    private AppUserOauthMapper oauthMapper;
    private TransactionOperations passThroughTx;
    private OAuthAccountMerger merger;

    @BeforeEach
    void setUp()
    {
        crypto = mock(CryptoService.class);
        userMapper = mock(AppUserMapper.class);
        oauthMapper = mock(AppUserOauthMapper.class);
        passThroughTx = new TransactionOperations()
        {
            @Override
            public <T> T execute(TransactionCallback<T> action)
            {
                return action.doInTransaction(new SimpleTransactionStatus());
            }
        };
        merger = new OAuthAccountMerger(crypto, userMapper, oauthMapper, passThroughTx);
    }

    @Test
    void nullOrBlankIdentityFailsWithoutTouchingMappers()
    {
        assertAuth1014(() -> merger.loginWithGoogle(null));
        assertAuth1014(() -> merger.loginWithGoogle(new GoogleTokenVerifier.GoogleIdentity(null, "a@b.com",
                "Nick", null)));
        assertAuth1014(() -> merger.loginWithGoogle(new GoogleTokenVerifier.GoogleIdentity("  ",
                "a@b.com", null, null)));
        assertAuth1014(() -> merger.loginWithApple(null, "Nick"));
        assertAuth1014(() -> merger.loginWithApple(
                new AppleTokenClient.AppleIdentity(null, "a@b.com", true, false, "rt"), "Nick"));
        assertAuth1014(() -> merger.loginWithApple(
                new AppleTokenClient.AppleIdentity("", "a@b.com", true, false, "rt"), "Nick"));
        verifyNoInteractions(userMapper, oauthMapper);
    }

    @Test
    void existingBindingWithoutUserFailsWith1014()
    {
        when(oauthMapper.selectByProviderAndSub("GOOGLE", "sub-dangling"))
                .thenReturn(binding(1L, "GOOGLE", "sub-dangling", "dangling@example.com", null));
        when(userMapper.selectByUserId(1L)).thenReturn(null);

        assertAuth1014(() -> merger.loginWithGoogle(googleIdentity("sub-dangling", "dangling@example.com")));
        verify(oauthMapper, never()).updateProviderEmail(anyLong(), anyString(), anyString(), any());
    }

    @Test
    void returningBindingRefreshesEmailAndAppleTokenOnlyWhenChanged()
    {
        // Google：provider_email 归一化后相同 → 不更新
        AppUser sameUser = activeUser(2L);
        when(oauthMapper.selectByProviderAndSub("GOOGLE", "sub-same")).thenReturn(
                binding(2L, "GOOGLE", "sub-same", "  User@Example.COM  ", null));
        when(userMapper.selectByUserId(2L)).thenReturn(sameUser);
        assertSame(sameUser, merger.loginWithGoogle(googleIdentity("sub-same", "user@example.com")));
        verify(oauthMapper, never()).updateProviderEmail(anyLong(), anyString(), anyString(), any());

        // Google：provider_email 为空 → normalize 后必须更新
        AppUser freshUser = activeUser(3L);
        when(oauthMapper.selectByProviderAndSub("GOOGLE", "sub-null-email"))
                .thenReturn(binding(3L, "GOOGLE", "sub-null-email", null, null));
        when(userMapper.selectByUserId(3L)).thenReturn(freshUser);
        assertSame(freshUser, merger.loginWithGoogle(googleIdentity("sub-null-email", "fresh@example.com")));
        verify(oauthMapper).updateProviderEmail(eq(3L), eq("fresh@example.com"), eq("APP"),
                any(LocalDateTime.class));

        // Apple：同一密文 refresh_token → 不重复写入
        when(crypto.encrypt("rt-1")).thenReturn("enc-1");
        AppUser appleUser = activeUser(4L);
        when(oauthMapper.selectByProviderAndSub("APPLE", "asub-same"))
                .thenReturn(binding(4L, "APPLE", "asub-same", "apple@example.com", "enc-1"));
        when(userMapper.selectByUserId(4L)).thenReturn(appleUser);
        assertSame(appleUser, merger.loginWithApple(
                appleIdentity("asub-same", "apple@example.com", "rt-1"), "Apple User"));
        verify(oauthMapper, never()).updateAppleRefreshToken(anyLong(), anyString(), anyString(), any());

        // Apple：身份未携带邮箱 → 不刷新 provider_email
        AppUser appleUserNoEmail = activeUser(6L);
        when(oauthMapper.selectByProviderAndSub("APPLE", "asub-noemail"))
                .thenReturn(binding(6L, "APPLE", "asub-noemail", "relay@privaterelay.appleid.com", null));
        when(userMapper.selectByUserId(6L)).thenReturn(appleUserNoEmail);
        assertSame(appleUserNoEmail, merger.loginWithApple(
                appleIdentity("asub-noemail", null, null), null));

        // Apple：新密文 → 覆盖存储
        when(crypto.encrypt("rt-2")).thenReturn("enc-2");
        AppUser appleUser2 = activeUser(5L);
        when(oauthMapper.selectByProviderAndSub("APPLE", "asub-new"))
                .thenReturn(binding(5L, "APPLE", "asub-new", "apple2@example.com", "enc-1"));
        when(userMapper.selectByUserId(5L)).thenReturn(appleUser2);
        assertSame(appleUser2, merger.loginWithApple(
                appleIdentity("asub-new", "apple2@example.com", "rt-2"), "Apple User"));
        verify(oauthMapper).updateAppleRefreshToken(eq(5L), eq("enc-2"), eq("APP"), any(LocalDateTime.class));
    }

    @Test
    void appleRefreshTokenEncryptionHandlesMissingBlankNullAndTooLongCiphertext()
    {
        when(crypto.encrypt("rt-ok")).thenReturn("enc-ok");
        when(crypto.encrypt("rt-c")).thenReturn(null);
        when(crypto.encrypt("rt-l")).thenReturn("x".repeat(501));
        when(oauthMapper.selectByProviderAndSub(eq("APPLE"), anyString())).thenReturn(null);
        when(userMapper.selectByEmail(anyString())).thenReturn(null);
        when(userMapper.insert(any(AppUser.class))).thenReturn(1);

        AppUser created = merger.loginWithApple(appleIdentity("asub-ok", "ok@example.com", "rt-ok"), "N");
        assertEquals("APPLE", created.getRegisterSource());
        assertNull(created.getPassword());
        // refresh_token 缺失（null / 空白）→ 不写密文
        merger.loginWithApple(appleIdentity("asub-null", "n@example.com", null), null);
        merger.loginWithApple(appleIdentity("asub-blank", "b@example.com", "   "), " ");
        // 加密返回 null / 超长密文 → 拒绝
        assertAuth1014(() -> merger.loginWithApple(appleIdentity("asub-nullcipher", "c@example.com", "rt-c"),
                "Nick"));
        assertAuth1014(() -> merger.loginWithApple(appleIdentity("asub-long", "l@example.com", "rt-l"),
                "x".repeat(80)));

        ArgumentCaptor<AppUserOauth> captor = ArgumentCaptor.forClass(AppUserOauth.class);
        verify(oauthMapper, times(3)).insert(captor.capture());
        List<AppUserOauth> bindings = new ArrayList<>(captor.getAllValues());
        assertEquals("enc-ok", bindings.get(0).getAppleRefreshToken());
        assertNull(bindings.get(1).getAppleRefreshToken());
        assertNull(bindings.get(2).getAppleRefreshToken());
        assertEquals("APPLE", bindings.get(0).getProvider());
    }

    @Test
    void newAppleUserNicknameIsTrimmedAndTruncated()
    {
        when(oauthMapper.selectByProviderAndSub(eq("APPLE"), anyString())).thenReturn(null);
        when(userMapper.selectByEmail(anyString())).thenReturn(null);
        when(userMapper.insert(any(AppUser.class))).thenReturn(1);

        AppUser trimmed = merger.loginWithApple(
                new AppleTokenClient.AppleIdentity("asub-name-1", "name1@example.com", true, false, null),
                "  Apple 昵称  ");
        assertEquals("Apple 昵称", trimmed.getNickName());

        String longName = "昵".repeat(80);
        AppUser truncated = merger.loginWithApple(
                new AppleTokenClient.AppleIdentity("asub-name-2", "name2@example.com", true, false, null),
                longName);
        assertEquals(64, truncated.getNickName().length());

        AppUser blank = merger.loginWithApple(
                new AppleTokenClient.AppleIdentity("asub-name-3", "name3@example.com", true, false, null),
                "   ");
        assertNull(blank.getNickName());
    }

    @Test
    void duplicateKeyRetrySucceedsRecoversExistingBindingOrRethrows()
    {
        TransactionOperations tx = mock(TransactionOperations.class);
        AppUser expected = activeUser(20L);
        when(tx.execute(any(TransactionCallback.class)))
                .thenThrow(new DuplicateKeyException("dup"))
                .thenReturn(expected);
        OAuthAccountMerger retryMerger = new OAuthAccountMerger(crypto, userMapper, oauthMapper, tx);
        assertSame(expected, retryMerger.loginWithGoogle(googleIdentity("sub-retry", "retry@example.com")));
        verify(tx, times(2)).execute(any(TransactionCallback.class));

        // 两次均冲突后，重查已落库的绑定并返回其用户
        TransactionOperations tx2 = mock(TransactionOperations.class);
        when(tx2.execute(any(TransactionCallback.class))).thenThrow(new DuplicateKeyException("dup"));
        when(oauthMapper.selectByProviderAndSub("GOOGLE", "sub-recovered"))
                .thenReturn(binding(21L, "GOOGLE", "sub-recovered", "recovered@example.com", null));
        AppUser recovered = activeUser(21L);
        when(userMapper.selectByUserId(21L)).thenReturn(recovered);
        OAuthAccountMerger recoverMerger = new OAuthAccountMerger(crypto, userMapper, oauthMapper, tx2);
        assertSame(recovered, recoverMerger.loginWithGoogle(googleIdentity("sub-recovered",
                "recovered@example.com")));

        // 两次均冲突但绑定不存在 → 抛出冲突异常
        when(oauthMapper.selectByProviderAndSub("GOOGLE", "sub-dup-none")).thenReturn(null);
        assertThrows(DuplicateKeyException.class, () -> recoverMerger.loginWithGoogle(
                googleIdentity("sub-dup-none", "dupnone@example.com")));

        // 两次均冲突且绑定指向已不存在的用户 → 抛出冲突异常
        when(oauthMapper.selectByProviderAndSub("GOOGLE", "sub-dup-nouser"))
                .thenReturn(binding(22L, "GOOGLE", "sub-dup-nouser", "dupnouser@example.com", null));
        when(userMapper.selectByUserId(22L)).thenReturn(null);
        assertThrows(DuplicateKeyException.class, () -> recoverMerger.loginWithGoogle(
                googleIdentity("sub-dup-nouser", "dupnouser@example.com")));

        // 首次冲突、重试失败为非冲突异常 → 原样抛出重试异常
        TransactionOperations tx3 = mock(TransactionOperations.class);
        when(tx3.execute(any(TransactionCallback.class)))
                .thenThrow(new DuplicateKeyException("dup"))
                .thenThrow(new IllegalStateException("retry-fail"));
        OAuthAccountMerger retryFailMerger = new OAuthAccountMerger(crypto, userMapper, oauthMapper, tx3);
        assertThrows(IllegalStateException.class, () -> retryFailMerger.loginWithGoogle(
                googleIdentity("sub-retry-fail", "retryfail@example.com")));

        // 首次即非冲突异常 → 不重试直接抛出
        TransactionOperations tx4 = mock(TransactionOperations.class);
        when(tx4.execute(any(TransactionCallback.class))).thenThrow(new IllegalStateException("first-fail"));
        OAuthAccountMerger firstFailMerger = new OAuthAccountMerger(crypto, userMapper, oauthMapper, tx4);
        assertThrows(IllegalStateException.class, () -> firstFailMerger.loginWithGoogle(
                googleIdentity("sub-first-fail", "firstfail@example.com")));
        verify(tx4, times(1)).execute(any(TransactionCallback.class));
    }

    @Test
    void duplicateKeyDetectionHandlesSqlState23505OtherSqlErrorsAndSelfCause()
    {
        TransactionOperations tx = mock(TransactionOperations.class);
        when(tx.execute(any(TransactionCallback.class)))
                .thenThrow(new RuntimeException(new SQLException("dup", "23505")));
        when(oauthMapper.selectByProviderAndSub("GOOGLE", "sub-sql"))
                .thenReturn(binding(30L, "GOOGLE", "sub-sql", "sql@example.com", null));
        AppUser recovered = activeUser(30L);
        when(userMapper.selectByUserId(30L)).thenReturn(recovered);
        OAuthAccountMerger sqlMerger = new OAuthAccountMerger(crypto, userMapper, oauthMapper, tx);
        assertSame(recovered, sqlMerger.loginWithGoogle(googleIdentity("sub-sql", "sql@example.com")));

        // SQLState 非 23505 → 非冲突异常直接抛出
        TransactionOperations tx2 = mock(TransactionOperations.class);
        when(tx2.execute(any(TransactionCallback.class)))
                .thenThrow(new RuntimeException(new SQLException("io", "08006")));
        OAuthAccountMerger ioMerger = new OAuthAccountMerger(crypto, userMapper, oauthMapper, tx2);
        assertThrows(RuntimeException.class, () -> ioMerger.loginWithGoogle(
                googleIdentity("sub-io", "io@example.com")));
        verify(tx2, times(1)).execute(any(TransactionCallback.class));

        // 自引用 cause → 遍历终止并判定为非冲突
        TransactionOperations tx3 = mock(TransactionOperations.class);
        when(tx3.execute(any(TransactionCallback.class))).thenThrow(new SelfCauseException());
        OAuthAccountMerger selfMerger = new OAuthAccountMerger(crypto, userMapper, oauthMapper, tx3);
        assertThrows(SelfCauseException.class, () -> selfMerger.loginWithGoogle(
                googleIdentity("sub-self", "self@example.com")));
    }

    @Test
    void autoBindHandlesNullBindingsOtherProviderSameSubConflictAndInactiveUsers()
    {
        // 绑定列表为 null：跳过冲突检测直接绑定
        AppUser user1 = activeUser(40L);
        when(oauthMapper.selectByProviderAndSub("GOOGLE", "g-null-bindings")).thenReturn(null);
        when(userMapper.selectByEmail("nullbind@example.com")).thenReturn(user1);
        when(oauthMapper.selectByUserId(40L)).thenReturn(null);
        assertSame(user1, merger.loginWithGoogle(googleIdentity("g-null-bindings", "nullbind@example.com")));
        verify(oauthMapper, times(1)).insert(any(AppUserOauth.class));

        // 其他渠道绑定不构成同渠道冲突
        AppUser user2 = activeUser(41L);
        when(oauthMapper.selectByProviderAndSub("GOOGLE", "g-other-provider")).thenReturn(null);
        when(userMapper.selectByEmail("otherprovider@example.com")).thenReturn(user2);
        when(oauthMapper.selectByUserId(41L)).thenReturn(
                List.of(binding(41L, "APPLE", "apple-sub", "otherprovider@example.com", null)));
        assertSame(user2, merger.loginWithGoogle(googleIdentity("g-other-provider",
                "otherprovider@example.com")));

        // 同渠道不同 sub → 冲突 AUTH-1008，不建立新绑定
        AppUser user3 = activeUser(42L);
        when(oauthMapper.selectByProviderAndSub("GOOGLE", "g-conflict")).thenReturn(null);
        when(userMapper.selectByEmail("conflict@example.com")).thenReturn(user3);
        when(oauthMapper.selectByUserId(42L)).thenReturn(
                List.of(binding(42L, "GOOGLE", "existing-google-sub", "conflict@example.com", null)));
        AuthException conflict = assertThrows(AuthException.class, () -> merger.loginWithGoogle(
                googleIdentity("g-conflict", "conflict@example.com")));
        assertEquals(AuthErrorCode.AUTH_1008, conflict.getErrorCode());

        // 停用/注销账号：原样返回，不建立绑定
        AppUser disabled = activeUser(43L);
        disabled.setStatus("1");
        when(userMapper.selectByEmail("disabled@example.com")).thenReturn(disabled);
        assertSame(disabled, merger.loginWithGoogle(googleIdentity("g-disabled", "disabled@example.com")));
        AppUser deleted = activeUser(44L);
        deleted.setDelFlag("2");
        when(userMapper.selectByEmail("deleted@example.com")).thenReturn(deleted);
        assertSame(deleted, merger.loginWithApple(appleIdentity("a-deleted", "deleted@example.com", null),
                null));
    }

    @Test
    void appleRelayOrUnverifiedEmailNeverMatchesExistingAccountOrWritesEmail()
    {
        AppUser existing = activeUser(50L);
        // 中继邮箱不得自动绑定已有邮箱账号；应新建 email=NULL 的账号
        when(userMapper.selectByEmail(anyString())).thenReturn(existing);
        when(oauthMapper.selectByProviderAndSub("APPLE", "a-relay")).thenReturn(null);
        when(userMapper.insert(any(AppUser.class))).thenAnswer(invocation -> {
            AppUser inserted = invocation.getArgument(0);
            inserted.setUserId(51L);
            return 1;
        });
        AppUser created = merger.loginWithApple(
                new AppleTokenClient.AppleIdentity("a-relay", "xyz@privaterelay.appleid.com", true, true, null),
                "Relay User");
        assertEquals(51L, created.getUserId());
        assertNull(created.getEmail());
        assertEquals("APPLE", created.getRegisterSource());
        assertEquals("Relay User", created.getNickName());
        verify(userMapper, never()).selectByEmail(anyString());

        // 未认证邮箱同样不匹配、不写 app_user.email
        when(oauthMapper.selectByProviderAndSub("APPLE", "a-unverified")).thenReturn(null);
        AppUser unverified = merger.loginWithApple(
                new AppleTokenClient.AppleIdentity("a-unverified", "unverified@example.com", false, false,
                        null), null);
        assertNull(unverified.getEmail());
        verify(userMapper, never()).selectByEmail(anyString());
    }

    // ------------------------------------------------------------------ helpers

    private static GoogleTokenVerifier.GoogleIdentity googleIdentity(String sub, String email)
    {
        return new GoogleTokenVerifier.GoogleIdentity(sub, email, "TYMO Google User",
                "https://example.com/avatar.png");
    }

    private static AppleTokenClient.AppleIdentity appleIdentity(String sub, String email, String refreshToken)
    {
        return new AppleTokenClient.AppleIdentity(sub, email, true, false, refreshToken);
    }

    private static void assertAuth1014(Runnable action)
    {
        AuthException ex = assertThrows(AuthException.class, action::run);
        assertEquals(AuthErrorCode.AUTH_1014, ex.getErrorCode());
    }

    private static AppUser activeUser(long uid)
    {
        AppUser user = new AppUser();
        user.setUserId(uid);
        user.setUserNo("user-no-" + uid);
        user.setEmail("user" + uid + "@example.com");
        user.setStatus("0");
        user.setDelFlag("0");
        return user;
    }

    private static AppUserOauth binding(long id, String provider, String sub, String providerEmail,
            String appleRefreshToken)
    {
        AppUserOauth binding = new AppUserOauth();
        binding.setId(id);
        binding.setUserId(id);
        binding.setProvider(provider);
        binding.setProviderUserId(sub);
        binding.setProviderEmail(providerEmail);
        binding.setAppleRefreshToken(appleRefreshToken);
        return binding;
    }

    private static final class SelfCauseException extends RuntimeException
    {
        private static final long serialVersionUID = 1L;

        @Override
        public Throwable getCause()
        {
            return this;
        }
    }
}
