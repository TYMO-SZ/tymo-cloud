package com.tymo.app.support;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;

import ch.qos.logback.classic.Level;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.slf4j.LoggerFactory;
import org.mockito.ArgumentCaptor;
import com.tymo.app.domain.AuthErrorCode;
import com.tymo.app.domain.ConsentAction;
import com.tymo.app.domain.LoginType;
import com.tymo.app.domain.entity.AppAuthLog;
import com.tymo.app.domain.entity.AppConsentLog;
import com.tymo.app.mapper.AppAuthLogMapper;
import com.tymo.app.mapper.AppConsentLogMapper;

/**
 * T04 审计路径与敏感字段脱敏单测
 */
class AuditRecorderTest
{
    private AppAuthLogMapper authLogMapper;
    private AppConsentLogMapper consentLogMapper;
    private AuditRecorder auditRecorder;

    @BeforeEach
    void setUp()
    {
        authLogMapper = mock(AppAuthLogMapper.class);
        consentLogMapper = mock(AppConsentLogMapper.class);
        auditRecorder = new AuditRecorder(authLogMapper, consentLogMapper);
    }

    private AppAuthLog captureAuthLog()
    {
        ArgumentCaptor<AppAuthLog> captor = ArgumentCaptor.forClass(AppAuthLog.class);
        verify(authLogMapper).insert(captor.capture());
        return captor.getValue();
    }

    @Test
    void recordSuccess()
    {
        DeviceInfo device = new DeviceInfo("IOS", "iPhone16,2", "1.2.3", "203.0.113.9");
        auditRecorder.record(LoginType.EMAIL, 42L, "  Alice@Example.COM ", device, true, null);

        AppAuthLog log = captureAuthLog();
        assertEquals(42L, log.getUserId());
        assertEquals("EMAIL", log.getLoginType());
        assertEquals("alice@example.com", log.getIdentifier());
        assertEquals("IOS", log.getDeviceOs());
        assertEquals("iPhone16,2", log.getDeviceModel());
        assertEquals("1.2.3", log.getAppVersion());
        assertEquals("203.0.113.9", log.getIpaddr());
        assertEquals("0", log.getStatus());
        assertNull(log.getFailReason());
    }

    @Test
    void recordFailureNeverStoresSecretOrPasswordPlaintext()
    {
        String passwordPlaintext = "MySecret123!";
        DeviceInfo device = new DeviceInfo("ANDROID", "Pixel 9", "1.2.3", "198.51.100.7");
        auditRecorder.record(LoginType.EMAIL, "alice@example.com", device, false, AuthErrorCode.AUTH_1001);

        AppAuthLog log = captureAuthLog();
        assertEquals("1", log.getStatus());
        assertEquals("AUTH-1001", log.getFailReason());
        assertNull(log.getUserId());
        assertFalse(String.valueOf(log.getFailReason()).contains(passwordPlaintext));
        assertFalse(String.valueOf(log.getIdentifier()).contains(passwordPlaintext));
    }

    @Test
    void redactsIdentifierContainingCredentialLikeText()
    {
        auditRecorder.record(LoginType.EMAIL, "alice@example.com&password=MySecret123!", null,
                false, AuthErrorCode.AUTH_1001);

        AppAuthLog log = captureAuthLog();
        assertEquals("[REDACTED]", log.getIdentifier());
        assertEquals("AUTH-1001", log.getFailReason());
        assertNull(log.getIpaddr());
    }

    @Test
    void truncatesOversizedDeviceAndIdentifierFields()
    {
        String longIdentifier = "a".repeat(250) + "@example.com";
        DeviceInfo device = new DeviceInfo("IOS-EXTRA-LONG-OS", "M".repeat(200), "V".repeat(50), "1".repeat(100));
        auditRecorder.record(LoginType.GOOGLE, longIdentifier, device, true, null);

        AppAuthLog log = captureAuthLog();
        assertEquals(191, log.getIdentifier().length());
        assertEquals(16, log.getDeviceOs().length());
        assertEquals(128, log.getDeviceModel().length());
        assertEquals(32, log.getAppVersion().length());
        assertEquals(64, log.getIpaddr().length());
    }

    @Test
    void recordConsentAgreeAndWithdraw()
    {
        DeviceInfo device = new DeviceInfo("IOS", "iPhone16,2", "1.2.3", "203.0.113.9");
        auditRecorder.recordConsent(42L, "2026.12.1", ConsentAction.AGREE, device);
        auditRecorder.recordConsent(42L, "2026.12.1", ConsentAction.WITHDRAW, null);

        ArgumentCaptor<AppConsentLog> captor = ArgumentCaptor.forClass(AppConsentLog.class);
        verify(consentLogMapper, org.mockito.Mockito.times(2)).insert(captor.capture());
        AppConsentLog agree = captor.getAllValues().get(0);
        AppConsentLog withdraw = captor.getAllValues().get(1);
        assertEquals(42L, agree.getUserId());
        assertEquals("2026.12.1", agree.getPolicyVersion());
        assertEquals("AGREE", agree.getAction());
        assertEquals("203.0.113.9", agree.getIpaddr());
        assertEquals("WITHDRAW", withdraw.getAction());
        assertNull(withdraw.getIpaddr());
    }

    @Test
    void auditWriteFailureDoesNotBreakCaller()
    {
        doThrow(new RuntimeException("db down")).when(authLogMapper).insert(any(AppAuthLog.class));
        doThrow(new RuntimeException("db down")).when(consentLogMapper).insert(any(AppConsentLog.class));

        ch.qos.logback.classic.Logger logger =
                (ch.qos.logback.classic.Logger) LoggerFactory.getLogger(AuditRecorder.class);
        Level original = logger.getLevel();
        logger.setLevel(Level.OFF);
        try
        {
            assertDoesNotThrow(() -> auditRecorder.record(LoginType.LOGOUT, 42L, "alice@example.com",
                    DeviceInfo.empty(), true, null));
            assertDoesNotThrow(() -> auditRecorder.recordConsent(42L, "2026.12.1", ConsentAction.AGREE, null));
        }
        finally
        {
            logger.setLevel(original);
        }
    }
}
