package com.tymo.app.service;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.time.LocalDateTime;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.transaction.TransactionStatus;
import org.springframework.transaction.support.SimpleTransactionStatus;
import org.springframework.transaction.support.TransactionCallback;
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
import com.tymo.app.support.AuditRecorder;
import com.tymo.app.support.DeviceInfo;

/**
 * T20 覆盖率：隐私同意（T17）撤回版本回退、动作校验与账号状态分支。
 *
 * @author tymo
 */
class ConsentServiceBranchTest
{
    private AppUserMapper userMapper;
    private PrivacyPolicyService policyService;
    private AuditRecorder auditRecorder;
    private ConsentService service;
    private final DeviceInfo device = new DeviceInfo("IOS", "iPhone16", "1.2.0", "10.0.0.1");

    @BeforeEach
    void setUp()
    {
        userMapper = mock(AppUserMapper.class);
        policyService = mock(PrivacyPolicyService.class);
        auditRecorder = mock(AuditRecorder.class);
        TransactionOperations tx = new TransactionOperations()
        {
            @Override
            public <T> T execute(TransactionCallback<T> action)
            {
                return action.doInTransaction(new SimpleTransactionStatus());
            }
        };
        service = new ConsentService(userMapper, policyService, auditRecorder, tx);
    }

    @Test
    void withdrawFallsBackFromMissingSubmittedVersionToRecordedOrCurrentPolicy()
    {
        AppUser user = activeUser(1001L, "2026.12.1");
        when(userMapper.selectByUserId(1001L)).thenReturn(user);

        ConsentResultVO result = service.consent(auth(1001L),
                new ConsentRequest(null, "WITHDRAW"), device);
        assertNull(result.privacyVersion());
        assertNull(result.privacyAgreedAt());
        verify(userMapper).updatePrivacyConsent(1001L, null, null, "APP");
        verify(auditRecorder).recordConsent(1001L, "2026.12.1", ConsentAction.WITHDRAW, device);

        // 提交空白版本且用户记录版本空白 → 回退当前生效政策
        user.setPrivacyVersion("   ");
        when(policyService.getCurrent()).thenReturn(policy("V2"));
        service.consent(auth(1001L), new ConsentRequest("   ", "WITHDRAW"), device);
        verify(auditRecorder).recordConsent(1001L, "V2", ConsentAction.WITHDRAW, device);

        // 用户记录版本为 null → 回退当前生效政策
        user.setPrivacyVersion(null);
        when(policyService.getCurrent()).thenReturn(policy("V3"));
        service.consent(auth(1001L), new ConsentRequest(null, "WITHDRAW"), device);
        verify(auditRecorder).recordConsent(1001L, "V3", ConsentAction.WITHDRAW, device);
    }

    @Test
    void withdrawUsesUnknownWhenNoVersionAvailableAndTruncatesOverlongRecordedVersion()
    {
        AppUser unknown = activeUser(1002L, null);
        when(userMapper.selectByUserId(1002L)).thenReturn(unknown);
        when(policyService.getCurrent()).thenReturn(null);
        service.consent(auth(1002L), new ConsentRequest(null, "WITHDRAW"), device);
        verify(auditRecorder).recordConsent(1002L, "UNKNOWN", ConsentAction.WITHDRAW, device);

        AppUser blankVersionPolicy = activeUser(1003L, "");
        when(userMapper.selectByUserId(1003L)).thenReturn(blankVersionPolicy);
        when(policyService.getCurrent()).thenReturn(policy("   "));
        service.consent(auth(1003L), new ConsentRequest(null, "WITHDRAW"), device);
        verify(auditRecorder).recordConsent(1003L, "UNKNOWN", ConsentAction.WITHDRAW, device);

        AppUser longVersion = activeUser(1004L, "x".repeat(40));
        when(userMapper.selectByUserId(1004L)).thenReturn(longVersion);
        service.consent(auth(1004L), new ConsentRequest(null, "WITHDRAW"), device);
        verify(auditRecorder).recordConsent(1004L, "x".repeat(32), ConsentAction.WITHDRAW, device);
    }

    @Test
    void withdrawRejectsOverlongSubmittedVersionAndMissingAction()
    {
        when(userMapper.selectByUserId(1005L)).thenReturn(activeUser(1005L, null));
        IllegalArgumentException tooLong = assertThrows(IllegalArgumentException.class,
                () -> service.consent(auth(1005L),
                        new ConsentRequest("y".repeat(33), "WITHDRAW"), device));
        assertNotNull(tooLong);

        IllegalArgumentException missingAction = assertThrows(IllegalArgumentException.class,
                () -> service.consent(auth(1005L), new ConsentRequest("2026.12.1", null), device));
        assertNotNull(missingAction);

        assertThrows(IllegalArgumentException.class,
                () -> service.consent(auth(1005L), new ConsentRequest("2026.12.1", "UNKNOWN"), device));
        assertThrows(IllegalArgumentException.class, () -> service.consent(auth(1005L), null, device));
        AuthException unauth = assertThrows(AuthException.class,
                () -> service.consent(null, new ConsentRequest("v", "AGREE"), device));
        assertEquals(AuthErrorCode.AUTH_1016, unauth.getErrorCode());
        verify(userMapper, never()).updatePrivacyConsent(any(), any(), any(), any());
    }

    @Test
    void rejectsDisabledDeletedOrMissingAccounts()
    {
        AppUser disabled = activeUser(1006L, null);
        disabled.setStatus("1");
        when(userMapper.selectByUserId(1006L)).thenReturn(disabled);
        assertAuth1002(() -> service.consent(auth(1006L), new ConsentRequest(null, "WITHDRAW"), device));

        AppUser deleted = activeUser(1007L, null);
        deleted.setDelFlag("2");
        when(userMapper.selectByUserId(1007L)).thenReturn(deleted);
        assertAuth1002(() -> service.consent(auth(1007L), new ConsentRequest(null, "WITHDRAW"), device));

        when(userMapper.selectByUserId(1008L)).thenReturn(null);
        assertAuth1002(() -> service.consent(auth(1008L), new ConsentRequest(null, "WITHDRAW"), device));
    }

    @Test
    void agreeTrimsSubmittedVersionAndWritesAudit()
    {
        when(userMapper.selectByUserId(3001L)).thenReturn(activeUser(3001L, null));
        when(policyService.requireCurrent("2026.12.1")).thenReturn(policy("2026.12.1"));

        ConsentResultVO result = service.consent(auth(3001L),
                new ConsentRequest(" 2026.12.1 ", "AGREE"), device);
        assertEquals("2026.12.1", result.privacyVersion());
        assertNotNull(result.privacyAgreedAt());
        verify(userMapper).updatePrivacyConsent(eq(3001L), eq("2026.12.1"),
                any(LocalDateTime.class), eq("APP"));
        verify(auditRecorder).recordConsent(eq(3001L), eq("2026.12.1"),
                eq(ConsentAction.AGREE), eq(device));
    }

    @Test
    void needConsentDelegatesForExistingUserAndReturnsFalseForUnknownUser()
    {
        when(userMapper.selectByUserId(2001L)).thenReturn(null);
        assertFalse(service.needConsent(2001L));

        AppUser user = activeUser(2002L, "2026.12.1");
        when(userMapper.selectByUserId(2002L)).thenReturn(user);
        when(policyService.needConsent("2026.12.1")).thenReturn(true);
        assertTrue(service.needConsent(2002L));
        verify(policyService).needConsent("2026.12.1");
    }

    private void assertAuth1002(Runnable action)
    {
        AuthException ex = assertThrows(AuthException.class, action::run);
        assertEquals(AuthErrorCode.AUTH_1002, ex.getErrorCode());
    }

    private static AuthContext.AuthenticatedUser auth(long uid)
    {
        return new AuthContext.AuthenticatedUser(uid, "user-no-" + uid, "sid-" + uid, "jti-" + uid, 2L);
    }

    private static AppUser activeUser(long uid, String privacyVersion)
    {
        AppUser user = new AppUser();
        user.setUserId(uid);
        user.setUserNo("user-no-" + uid);
        user.setEmail("user" + uid + "@example.com");
        user.setStatus("0");
        user.setDelFlag("0");
        user.setPrivacyVersion(privacyVersion);
        return user;
    }

    private static AppPrivacyPolicy policy(String version)
    {
        AppPrivacyPolicy policy = new AppPrivacyPolicy();
        policy.setVersion(version);
        policy.setIsCurrent("1");
        return policy;
    }
}
