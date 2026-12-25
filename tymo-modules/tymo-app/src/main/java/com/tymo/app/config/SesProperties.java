package com.tymo.app.config;

import jakarta.annotation.PostConstruct;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import software.amazon.awssdk.regions.Region;
import software.amazon.awssdk.services.sesv2.SesV2Client;

/**
 * AWS SES v2 发信配置。
 * <p>
 * 区域、发件人地址与启用开关均由环境变量注入，不写入配置文件；
 * 默认 {@code enabled=false}，本地/测试环境不创建 AWS 客户端、不触发真实发信。
 *
 * @author tymo
 */
@Configuration
@ConfigurationProperties(prefix = "tymo.app.auth.ses")
public class SesProperties
{
    private boolean enabled = false;
    private String region;
    private String fromAddress;
    private String fromName = "TYMO";
    private int maxAttempts = 3;
    private long baseBackoffMillis = 200L;

    @PostConstruct
    public void validate()
    {
        if (!enabled)
        {
            return;
        }
        if (isBlank(region) || isBlank(fromAddress))
        {
            throw new IllegalStateException("AWS SES region and from-address must be set when SES is enabled");
        }
        if (maxAttempts < 1 || maxAttempts > 5)
        {
            throw new IllegalStateException("SES max-attempts must be between 1 and 5");
        }
        if (baseBackoffMillis < 0)
        {
            throw new IllegalStateException("SES base-backoff-millis must not be negative");
        }
    }

    @Bean
    @ConditionalOnProperty(prefix = "tymo.app.auth.ses", name = "enabled", havingValue = "true")
    public SesV2Client sesV2Client()
    {
        return SesV2Client.builder().region(Region.of(region)).build();
    }

    private static boolean isBlank(String value)
    {
        return value == null || value.isBlank();
    }

    public boolean isEnabled()
    {
        return enabled;
    }

    public void setEnabled(boolean enabled)
    {
        this.enabled = enabled;
    }

    public String getRegion()
    {
        return region;
    }

    public void setRegion(String region)
    {
        this.region = region;
    }

    public String getFromAddress()
    {
        return fromAddress;
    }

    public void setFromAddress(String fromAddress)
    {
        this.fromAddress = fromAddress;
    }

    public String getFromName()
    {
        return fromName;
    }

    public void setFromName(String fromName)
    {
        this.fromName = fromName;
    }

    public int getMaxAttempts()
    {
        return maxAttempts;
    }

    public void setMaxAttempts(int maxAttempts)
    {
        this.maxAttempts = maxAttempts;
    }

    public long getBaseBackoffMillis()
    {
        return baseBackoffMillis;
    }

    public void setBaseBackoffMillis(long baseBackoffMillis)
    {
        this.baseBackoffMillis = baseBackoffMillis;
    }
}
