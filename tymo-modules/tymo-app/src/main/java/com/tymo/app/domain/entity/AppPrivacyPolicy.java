package com.tymo.app.domain.entity;

import java.io.Serial;
import java.io.Serializable;
import java.time.LocalDateTime;

/**
 * App隐私政策版本表 app_privacy_policy
 * 字段与 ry_cloud.public.app_privacy_policy 一一对应
 */
public class AppPrivacyPolicy implements Serializable
{
    @Serial
    private static final long serialVersionUID = 1L;

    /** 政策版本号，如 2026.12.1 */
    private String version;

    /** 生效时间 */
    private LocalDateTime effectiveTime;

    /** 政策页面地址 */
    private String policyUrl;

    /** 是否当前生效版本（0否 1是，仅允许一条为1） */
    private String isCurrent;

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

    public String getVersion()
    {
        return version;
    }

    public void setVersion(String version)
    {
        this.version = version;
    }

    public LocalDateTime getEffectiveTime()
    {
        return effectiveTime;
    }

    public void setEffectiveTime(LocalDateTime effectiveTime)
    {
        this.effectiveTime = effectiveTime;
    }

    public String getPolicyUrl()
    {
        return policyUrl;
    }

    public void setPolicyUrl(String policyUrl)
    {
        this.policyUrl = policyUrl;
    }

    public String getIsCurrent()
    {
        return isCurrent;
    }

    public void setIsCurrent(String isCurrent)
    {
        this.isCurrent = isCurrent;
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
        return "AppPrivacyPolicy{version='" + version + "', isCurrent='" + isCurrent + "'}";
    }
}
