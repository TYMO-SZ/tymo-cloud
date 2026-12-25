package com.tymo.app.service;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import org.junit.jupiter.api.Test;
import com.tymo.app.domain.AuthErrorCode;
import com.tymo.app.domain.AuthException;
import com.tymo.app.domain.entity.AppPrivacyPolicy;
import com.tymo.app.mapper.AppPrivacyPolicyMapper;

/**
 * T20 覆盖率：隐私政策读取、5 分钟缓存、未配置/空白版本拒绝（AUTH-1003）。
 *
 * @author tymo
 */
class PrivacyPolicyServiceTest
{
    @Test
    void disabledCacheReadsMapperEveryTime()
    {
        AppPrivacyPolicyMapper mapper = mock(AppPrivacyPolicyMapper.class);
        when(mapper.selectCurrent()).thenReturn(policy("V1"), policy("V2"));
        PrivacyPolicyService service = new PrivacyPolicyService(mapper, 0L);

        assertEquals("V1", service.getCurrent().getVersion());
        assertEquals("V2", service.getCurrent().getVersion());
        verify(mapper, times(2)).selectCurrent();
    }

    @Test
    void cachesCurrentPolicyWithinTtlAndRefreshesAfterEvictOrExpiry() throws Exception
    {
        AppPrivacyPolicyMapper mapper = mock(AppPrivacyPolicyMapper.class);
        when(mapper.selectCurrent()).thenReturn(policy("V1"), policy("V2"), policy("V3"));
        PrivacyPolicyService service = new PrivacyPolicyService(mapper, 60_000L);

        AppPrivacyPolicy first = service.getCurrent();
        assertSame(first, service.getCurrent());
        verify(mapper, times(1)).selectCurrent();

        service.evictCache();
        assertEquals("V2", service.getCurrent().getVersion());
        verify(mapper, times(2)).selectCurrent();

        PrivacyPolicyService shortTtl = new PrivacyPolicyService(mapper, 1L);
        when(mapper.selectCurrent()).thenReturn(policy("V3"), policy("V4"));
        assertEquals("V3", shortTtl.getCurrent().getVersion());
        Thread.sleep(20L);
        assertEquals("V4", shortTtl.getCurrent().getVersion());
    }

    @Test
    void neverCachesMissingOrBlankPolicy()
    {
        AppPrivacyPolicyMapper mapper = mock(AppPrivacyPolicyMapper.class);
        when(mapper.selectCurrent()).thenReturn(null, policy(null), policy("   "), policy("V4"));
        PrivacyPolicyService service = new PrivacyPolicyService(mapper, 60_000L);

        assertNull(service.getCurrent());
        assertNull(service.getCurrent().getVersion());
        assertEquals("   ", service.getCurrent().getVersion());
        assertEquals("V4", service.getCurrent().getVersion());
        assertEquals("V4", service.getCurrent().getVersion());
        verify(mapper, times(4)).selectCurrent();
    }

    @Test
    void requireCurrentRejectsMissingBlankAndMismatchedVersions()
    {
        AppPrivacyPolicyMapper mapper = mock(AppPrivacyPolicyMapper.class);
        when(mapper.selectCurrent()).thenReturn(null, policy(null), policy("  "));
        PrivacyPolicyService service = new PrivacyPolicyService(mapper, 0L);

        assertAuth1003(() -> service.requireCurrent("V1"));
        assertAuth1003(() -> service.requireCurrent("V1"));
        assertAuth1003(() -> service.requireCurrent("V1"));

        when(mapper.selectCurrent()).thenReturn(policy("V1"));
        assertAuth1003(() -> service.requireCurrent(null));
        assertAuth1003(() -> service.requireCurrent("V0"));
        assertEquals("V1", service.requireCurrent(" V1 ").getVersion());
    }

    @Test
    void needConsentReturnsFalseWhenPolicyMissingAndComparesVersionsOtherwise()
    {
        AppPrivacyPolicyMapper mapper = mock(AppPrivacyPolicyMapper.class);
        when(mapper.selectCurrent()).thenReturn(null, policy(null), policy("  "),
                policy("V1"), policy("V1"), policy("V1"));
        PrivacyPolicyService service = new PrivacyPolicyService(mapper, 0L);

        assertFalse(service.needConsent("V1"));
        assertFalse(service.needConsent("V1"));
        assertFalse(service.needConsent("V1"));
        assertTrue(service.needConsent(null));
        assertFalse(service.needConsent("V1"));
        assertTrue(service.needConsent("V0"));
    }

    private static void assertAuth1003(org.junit.jupiter.api.function.Executable action)
    {
        AuthException ex = assertThrows(AuthException.class, action);
        assertEquals(AuthErrorCode.AUTH_1003, ex.getErrorCode());
    }

    private static AppPrivacyPolicy policy(String version)
    {
        AppPrivacyPolicy policy = new AppPrivacyPolicy();
        policy.setVersion(version);
        policy.setIsCurrent("1");
        return policy;
    }
}
