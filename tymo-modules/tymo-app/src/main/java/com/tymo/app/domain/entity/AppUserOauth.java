package com.tymo.app.domain.entity;

import java.io.Serial;
import java.io.Serializable;
import java.time.LocalDateTime;
import com.fasterxml.jackson.annotation.JsonIgnore;

/**
 * App第三方账号绑定表 app_user_oauth
 * 字段与 ry_cloud.public.app_user_oauth 一一对应
 */
public class AppUserOauth implements Serializable
{
    @Serial
    private static final long serialVersionUID = 1L;

    /** 主键 */
    private Long id;

    /** App用户ID */
    private Long userId;

    /** 登录渠道（GOOGLE/APPLE/EMAIL） */
    private String provider;

    /** 第三方唯一标识（Google sub / Apple sub） */
    private String providerUserId;

    /** 第三方返回邮箱（可能为Apple中继地址） */
    private String providerEmail;

    /** Apple刷新令牌（AES-GCM 加密存储，用于账号注销 revoke）；禁止序列化输出 */
    @JsonIgnore
    private String appleRefreshToken;

    /** 绑定时间 */
    private LocalDateTime bindTime;

    /** 创建者 */
    private String createBy;

    /** 创建时间 */
    private LocalDateTime createTime;

    /** 更新者 */
    private String updateBy;

    /** 更新时间 */
    private LocalDateTime updateTime;

    /** 备注 */
    private String remark;

    public Long getId()
    {
        return id;
    }

    public void setId(Long id)
    {
        this.id = id;
    }

    public Long getUserId()
    {
        return userId;
    }

    public void setUserId(Long userId)
    {
        this.userId = userId;
    }

    public String getProvider()
    {
        return provider;
    }

    public void setProvider(String provider)
    {
        this.provider = provider;
    }

    public String getProviderUserId()
    {
        return providerUserId;
    }

    public void setProviderUserId(String providerUserId)
    {
        this.providerUserId = providerUserId;
    }

    public String getProviderEmail()
    {
        return providerEmail;
    }

    public void setProviderEmail(String providerEmail)
    {
        this.providerEmail = providerEmail;
    }

    @JsonIgnore
    public String getAppleRefreshToken()
    {
        return appleRefreshToken;
    }

    public void setAppleRefreshToken(String appleRefreshToken)
    {
        this.appleRefreshToken = appleRefreshToken;
    }

    public LocalDateTime getBindTime()
    {
        return bindTime;
    }

    public void setBindTime(LocalDateTime bindTime)
    {
        this.bindTime = bindTime;
    }

    public String getCreateBy()
    {
        return createBy;
    }

    public void setCreateBy(String createBy)
    {
        this.createBy = createBy;
    }

    public LocalDateTime getCreateTime()
    {
        return createTime;
    }

    public void setCreateTime(LocalDateTime createTime)
    {
        this.createTime = createTime;
    }

    public String getUpdateBy()
    {
        return updateBy;
    }

    public void setUpdateBy(String updateBy)
    {
        this.updateBy = updateBy;
    }

    public LocalDateTime getUpdateTime()
    {
        return updateTime;
    }

    public void setUpdateTime(LocalDateTime updateTime)
    {
        this.updateTime = updateTime;
    }

    public String getRemark()
    {
        return remark;
    }

    public void setRemark(String remark)
    {
        this.remark = remark;
    }

    @Override
    public String toString()
    {
        return "AppUserOauth{" +
                "id=" + id +
                ", userId=" + userId +
                ", provider='" + provider + '\'' +
                ", providerUserId='" + providerUserId + '\'' +
                ", providerEmail='" + providerEmail + '\'' +
                ", bindTime=" + bindTime +
                '}';
    }
}
