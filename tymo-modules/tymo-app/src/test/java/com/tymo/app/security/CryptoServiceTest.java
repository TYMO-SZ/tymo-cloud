package com.tymo.app.security;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.Base64;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/**
 * T05 验收：BCrypt cost 12、验证码加盐 SHA-256、AES-256-GCM 加解密。
 *
 * @author tymo
 */
class CryptoServiceTest
{
    private CryptoService cryptoService;

    @BeforeEach
    void setUp()
    {
        cryptoService = new CryptoService(TestSecurityKeys.newProperties());
    }

    @Test
    void bcryptUsesCost12AndMatchesOnlyCorrectPassword()
    {
        String hash = cryptoService.hashPassword("Str0ng!Pass#2026");
        assertTrue(hash.startsWith("$2a$12$") || hash.startsWith("$2b$12$"), "BCrypt cost must be 12: " + hash);
        assertNotEquals("Str0ng!Pass#2026", hash);
        assertTrue(cryptoService.matchesPassword("Str0ng!Pass#2026", hash));
        assertFalse(cryptoService.matchesPassword("wrong-password", hash));
        assertFalse(cryptoService.matchesPassword(null, hash));
        assertFalse(cryptoService.matchesPassword("Str0ng!Pass#2026", null));
        assertFalse(cryptoService.matchesPassword("Str0ng!Pass#2026", ""));
    }

    @Test
    void otpHashIsSaltedAndVerifiedInConstantTime()
    {
        String salt1 = cryptoService.generateOtpSalt();
        String salt2 = cryptoService.generateOtpSalt();
        assertNotEquals(salt1, salt2);

        String hash1 = cryptoService.hashOtp("482910", salt1);
        String hash2 = cryptoService.hashOtp("482910", salt2);
        assertNotEquals(hash1, hash2, "Different salt must produce different hash");
        assertEquals(hash1, cryptoService.hashOtp("482910", salt1));
        assertFalse(hash1.contains("482910"));

        assertTrue(cryptoService.matchesOtp("482910", salt1, hash1));
        assertFalse(cryptoService.matchesOtp("482911", salt1, hash1));
        assertFalse(cryptoService.matchesOtp("482910", salt2, hash1));
        assertFalse(cryptoService.matchesOtp(null, salt1, hash1));
        assertFalse(cryptoService.matchesOtp("482910", null, hash1));
        assertFalse(cryptoService.matchesOtp("482910", salt1, null));
    }

    @Test
    void aesGcmRoundTripAndTamperDetection()
    {
        String secret = "apple-refresh-token-eyJhbGciOiJFUzI1NiJ9.payload";
        String cipher1 = cryptoService.encrypt(secret);
        String cipher2 = cryptoService.encrypt(secret);
        assertNotEquals(cipher1, cipher2, "Random IV must be used per encryption");
        assertFalse(cipher1.contains("apple-refresh-token"));
        assertEquals(secret, cryptoService.decrypt(cipher1));
        assertEquals(secret, cryptoService.decrypt(cipher2));

        assertNull(cryptoService.encrypt(null));
        assertNull(cryptoService.decrypt(null));

        // 篡改 GCM tag 最后一字节必须解密失败
        byte[] raw = Base64.getDecoder().decode(cipher1);
        raw[raw.length - 1] ^= 0x01;
        String tampered = Base64.getEncoder().encodeToString(raw);
        assertThrows(IllegalStateException.class, () -> cryptoService.decrypt(tampered));
        assertThrows(IllegalStateException.class, () -> cryptoService.decrypt("not-base64!!!"));
        assertDoesNotThrow(() -> cryptoService.decrypt(cryptoService.encrypt("")));
    }
}
