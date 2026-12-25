package com.tymo.app.config;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.context.annotation.Configuration;
import com.tymo.app.domain.AuthErrorCode;
import com.tymo.app.domain.AuthException;

/**
 * OAuth 配置（App 原生 SDK 登录）。
 * <p>
 * 客户端凭据、JWKS 与 Apple 私钥全部来自 Nacos/环境变量，不写入源码。
 * 原生流程无浏览器授权跳转与服务端回调，因此不包含授权端点、回调白名单或 deep link 配置；
 * 凭据与受众白名单未配置时对应 provider 不可用，一律返回 {@code AUTH-1014}。
 *
 * @author tymo
 */
@Configuration
@ConfigurationProperties(prefix = "tymo.app.auth.oauth")
public class OAuthProperties
{
    private Map<String, ProviderProperties> providers = new HashMap<>();

    /**
     * 原生 SDK 登录使用：仅要求 provider 已配置且具备凭据或受众白名单；
     * 不要求 Web 授权端点（原生流程无浏览器授权跳转）。
     */
    public ProviderProperties requireNativeProvider(String provider)
    {
        if (isBlank(provider))
        {
            throw new AuthException(AuthErrorCode.AUTH_1014);
        }
        ProviderProperties config = providers.get(provider.trim().toLowerCase(Locale.ROOT));
        if (config == null || (isBlank(config.getClientId())
                && (config.getAllowedAudiences() == null || config.getAllowedAudiences().isEmpty())))
        {
            throw new AuthException(AuthErrorCode.AUTH_1014);
        }
        return config;
    }

    /**
     * 解析 id_token 可接受的 {@code aud} 白名单：allowed-audiences 与 client-id 合并去重；
     * 均为空时视为配置缺失。
     */
    public List<String> resolveAudiences(ProviderProperties config)
    {
        LinkedHashSet<String> audiences = new LinkedHashSet<>();
        if (config != null && config.getAllowedAudiences() != null)
        {
            for (String audience : config.getAllowedAudiences())
            {
                if (!isBlank(audience))
                {
                    audiences.add(audience.trim());
                }
            }
        }
        if (config != null && !isBlank(config.getClientId()))
        {
            audiences.add(config.getClientId().trim());
        }
        if (audiences.isEmpty())
        {
            throw new AuthException(AuthErrorCode.AUTH_1014);
        }
        return List.copyOf(audiences);
    }

    private static boolean isBlank(String value)
    {
        return value == null || value.isBlank();
    }

    public Map<String, ProviderProperties> getProviders()
    {
        return providers;
    }

    public void setProviders(Map<String, ProviderProperties> providers)
    {
        this.providers = providers == null ? new HashMap<>() : providers;
    }

    /** 单个 OAuth Provider 配置（Google / Apple 原生 SDK 登录）。 */
    public static class ProviderProperties
    {
        /** 令牌端点（Apple 授权码换 refresh_token） */
        private String tokenEndpoint;
        /** Apple 吊销（revoke）端点，仅 Apple 使用 */
        private String revokeEndpoint;
        private String clientId;
        /** JWKS 公钥集地址（id_token 验签用，必须 https） */
        private String jwksUri;
        /**
         * 原生 SDK id_token 可接受的受众白名单（Google：Android/iOS/Web Client ID；
         * Apple：Bundle ID 或其它 Service ID）。与 client-id 合并校验。
         */
        private List<String> allowedAudiences = new ArrayList<>();
        /** Apple Team ID（client_secret JWT 的 iss） */
        private String teamId;
        /** Apple Key ID（client_secret JWT header 的 kid） */
        private String keyId;
        /** Apple 私钥 PEM（PKCS#8 EC P-256），仅环境变量注入 */
        private String privateKey;
        /** Apple client_secret 有效期（秒），必须 ≤ 6 个月 */
        private long secretTtlSeconds = 3600L;

        public List<String> getAllowedAudiences()
        {
            return allowedAudiences;
        }

        public void setAllowedAudiences(List<String> allowedAudiences)
        {
            this.allowedAudiences = allowedAudiences == null ? new ArrayList<>() : allowedAudiences;
        }

        public String getRevokeEndpoint()
        {
            return revokeEndpoint;
        }

        public void setRevokeEndpoint(String revokeEndpoint)
        {
            this.revokeEndpoint = revokeEndpoint;
        }

        public String getTeamId()
        {
            return teamId;
        }

        public void setTeamId(String teamId)
        {
            this.teamId = teamId;
        }

        public String getKeyId()
        {
            return keyId;
        }

        public void setKeyId(String keyId)
        {
            this.keyId = keyId;
        }

        public String getPrivateKey()
        {
            return privateKey;
        }

        public void setPrivateKey(String privateKey)
        {
            this.privateKey = privateKey;
        }

        public long getSecretTtlSeconds()
        {
            return secretTtlSeconds;
        }

        public void setSecretTtlSeconds(long secretTtlSeconds)
        {
            this.secretTtlSeconds = secretTtlSeconds;
        }

        public String getTokenEndpoint()
        {
            return tokenEndpoint;
        }

        public void setTokenEndpoint(String tokenEndpoint)
        {
            this.tokenEndpoint = tokenEndpoint;
        }

        public String getClientId()
        {
            return clientId;
        }

        public void setClientId(String clientId)
        {
            this.clientId = clientId;
        }

        public String getJwksUri()
        {
            return jwksUri;
        }

        public void setJwksUri(String jwksUri)
        {
            this.jwksUri = jwksUri;
        }
    }
}
