package com.tymo.app.config;

import jakarta.annotation.PostConstruct;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.context.annotation.Configuration;

/**
 * AWS SNS 退信/投诉 Webhook 配置。
 * <p>
 * Topic ARN 与启用开关由环境变量注入，不写入源码；默认 disabled，
 * 生产启用后仅接受来自 {@code AUTH_SNS_TOPIC_ARN} 且签名有效的通知。
 *
 * @author tymo
 */
@Configuration
@ConfigurationProperties(prefix = "tymo.app.auth.sns")
public class SnsProperties
{
    private boolean enabled = false;
    private String topicArn;
    private int maxClockSkewSeconds = 900;
    private int connectTimeoutMillis = 5000;
    private int readTimeoutMillis = 5000;

    @PostConstruct
    public void validate()
    {
        if (!enabled)
        {
            return;
        }
        if (topicArn == null || !(topicArn.startsWith("arn:aws:sns:") || topicArn.startsWith("arn:aws-cn:sns:")))
        {
            throw new IllegalStateException("Valid SNS topic ARN is required when SNS is enabled");
        }
        if (maxClockSkewSeconds < 60 || maxClockSkewSeconds > 3600)
        {
            throw new IllegalStateException("SNS max-clock-skew-seconds must be between 60 and 3600");
        }
    }

    public boolean isEnabled()
    {
        return enabled;
    }

    public void setEnabled(boolean enabled)
    {
        this.enabled = enabled;
    }

    public String getTopicArn()
    {
        return topicArn;
    }

    public void setTopicArn(String topicArn)
    {
        this.topicArn = topicArn;
    }

    public int getMaxClockSkewSeconds()
    {
        return maxClockSkewSeconds;
    }

    public void setMaxClockSkewSeconds(int maxClockSkewSeconds)
    {
        this.maxClockSkewSeconds = maxClockSkewSeconds;
    }

    public int getConnectTimeoutMillis()
    {
        return connectTimeoutMillis;
    }

    public void setConnectTimeoutMillis(int connectTimeoutMillis)
    {
        this.connectTimeoutMillis = connectTimeoutMillis;
    }

    public int getReadTimeoutMillis()
    {
        return readTimeoutMillis;
    }

    public void setReadTimeoutMillis(int readTimeoutMillis)
    {
        this.readTimeoutMillis = readTimeoutMillis;
    }
}
