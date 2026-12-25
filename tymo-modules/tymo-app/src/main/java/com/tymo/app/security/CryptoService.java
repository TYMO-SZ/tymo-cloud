package com.tymo.app.security;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Base64;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.stereotype.Component;
import com.tymo.app.config.JwtProperties;

/**
 * C 端认证敏感数据加解密组件。
 * <ul>
 *   <li>密码：BCrypt，cost 12（每次哈希约 200–300ms），不匹配 null/空串。</li>
 *   <li>邮箱验证码：随机盐 + SHA-256，Redis 只存哈希，校验用常量时间比较。</li>
 *   <li>{@code apple_refresh_token}：AES-256-GCM，12 字节随机 IV，
 *       存储格式 {@code Base64(iv || ciphertext || tag)}（tag 128 bit）。</li>
 * </ul>
 * 不引入完整 Spring Security，仅使用 {@code spring-security-crypto} 的编码器。
 *
 * @author tymo
 */
@Component
public class CryptoService
{
    private static final int BCRYPT_COST = 12;
    private static final int OTP_SALT_BYTES = 16;
    private static final int GCM_IV_BYTES = 12;
    private static final int GCM_TAG_BITS = 128;
    private static final String AES_ALGORITHM = "AES/GCM/NoPadding";

    private final BCryptPasswordEncoder passwordEncoder = new BCryptPasswordEncoder(BCRYPT_COST);
    private final SecureRandom secureRandom = new SecureRandom();
    private final SecretKeySpec aesKey;

    public CryptoService(JwtProperties properties)
    {
        properties.getCrypto().validate();
        byte[] keyBytes = Base64.getDecoder().decode(properties.getCrypto().getAesKey().trim());
        this.aesKey = new SecretKeySpec(keyBytes, "AES");
    }

    /** 生成 BCrypt 密码哈希（cost 12）。 */
    public String hashPassword(String rawPassword)
    {
        if (rawPassword == null || rawPassword.isEmpty())
        {
            throw new IllegalArgumentException("rawPassword must not be empty");
        }
        return passwordEncoder.encode(rawPassword);
    }

    /** 校验密码；无密码或哈希为空时返回 false（OAuth-only 账号）。 */
    public boolean matchesPassword(String rawPassword, String encodedPassword)
    {
        if (rawPassword == null || encodedPassword == null || encodedPassword.isBlank())
        {
            return false;
        }
        return passwordEncoder.matches(rawPassword, encodedPassword);
    }

    /** 生成验证码随机盐（Base64）。 */
    public String generateOtpSalt()
    {
        byte[] salt = new byte[OTP_SALT_BYTES];
        secureRandom.nextBytes(salt);
        return Base64.getEncoder().encodeToString(salt);
    }

    /** 验证码加盐 SHA-256，返回 Base64 摘要。 */
    public String hashOtp(String code, String salt)
    {
        if (code == null || salt == null)
        {
            throw new IllegalArgumentException("code / salt must not be null");
        }
        try
        {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            byte[] hash = digest.digest((salt + ":" + code).getBytes(StandardCharsets.UTF_8));
            return Base64.getEncoder().encodeToString(hash);
        }
        catch (GeneralSecurityException e)
        {
            throw new IllegalStateException("SHA-256 not available", e);
        }
    }

    /** 常量时间比较验证码摘要。 */
    public boolean matchesOtp(String code, String salt, String expectedHash)
    {
        if (code == null || salt == null || expectedHash == null)
        {
            return false;
        }
        return MessageDigest.isEqual(
                hashOtp(code, salt).getBytes(StandardCharsets.UTF_8),
                expectedHash.getBytes(StandardCharsets.UTF_8));
    }

    /** AES-256-GCM 加密敏感串（如 apple_refresh_token）。 */
    public String encrypt(String plaintext)
    {
        if (plaintext == null)
        {
            return null;
        }
        try
        {
            byte[] iv = new byte[GCM_IV_BYTES];
            secureRandom.nextBytes(iv);
            Cipher cipher = Cipher.getInstance(AES_ALGORITHM);
            cipher.init(Cipher.ENCRYPT_MODE, aesKey, new GCMParameterSpec(GCM_TAG_BITS, iv));
            byte[] ciphertext = cipher.doFinal(plaintext.getBytes(StandardCharsets.UTF_8));
            byte[] payload = new byte[iv.length + ciphertext.length];
            System.arraycopy(iv, 0, payload, 0, iv.length);
            System.arraycopy(ciphertext, 0, payload, iv.length, ciphertext.length);
            return Base64.getEncoder().encodeToString(payload);
        }
        catch (GeneralSecurityException e)
        {
            throw new IllegalStateException("Failed to encrypt sensitive payload", e);
        }
    }

    /** AES-256-GCM 解密；密文被篡改或格式非法时抛异常，不返回明文片段。 */
    public String decrypt(String ciphertext)
    {
        if (ciphertext == null)
        {
            return null;
        }
        try
        {
            byte[] payload = Base64.getDecoder().decode(ciphertext.trim());
            if (payload.length < GCM_IV_BYTES + GCM_TAG_BITS / 8)
            {
                throw new IllegalArgumentException("Invalid ciphertext length");
            }
            byte[] iv = new byte[GCM_IV_BYTES];
            System.arraycopy(payload, 0, iv, 0, GCM_IV_BYTES);
            byte[] encrypted = new byte[payload.length - GCM_IV_BYTES];
            System.arraycopy(payload, GCM_IV_BYTES, encrypted, 0, encrypted.length);
            Cipher cipher = Cipher.getInstance(AES_ALGORITHM);
            cipher.init(Cipher.DECRYPT_MODE, aesKey, new GCMParameterSpec(GCM_TAG_BITS, iv));
            return new String(cipher.doFinal(encrypted), StandardCharsets.UTF_8);
        }
        catch (GeneralSecurityException | IllegalArgumentException e)
        {
            throw new IllegalStateException("Failed to decrypt sensitive payload", e);
        }
    }
}
