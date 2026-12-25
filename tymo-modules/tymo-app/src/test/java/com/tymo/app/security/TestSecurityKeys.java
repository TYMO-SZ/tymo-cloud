package com.tymo.app.security;

import java.security.SecureRandom;
import java.util.Base64;
import com.tymo.app.config.JwtProperties;

/**
 * 测试专用随机密钥工厂：每次运行生成 512bit HS512 密钥与 256bit AES 密钥，
 * 避免把任何密钥字面量提交到代码库。
 *
 * @author tymo
 */
public final class TestSecurityKeys
{
    private static final SecureRandom RANDOM = new SecureRandom();

    private TestSecurityKeys()
    {
    }

    public static JwtProperties newProperties()
    {
        byte[] jwtSecret = new byte[64];
        byte[] aesSecret = new byte[32];
        RANDOM.nextBytes(jwtSecret);
        RANDOM.nextBytes(aesSecret);
        JwtProperties properties = new JwtProperties();
        properties.getJwt().setSecret(Base64.getEncoder().encodeToString(jwtSecret));
        properties.getCrypto().setAesKey(Base64.getEncoder().encodeToString(aesSecret));
        return properties;
    }
}
