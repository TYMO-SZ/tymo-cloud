package com.tymo.system.domain;

import java.util.Date;
import com.fasterxml.jackson.annotation.JsonFormat;
import com.tymo.common.core.web.domain.BaseEntity;

/**
 * C 端会员第三方绑定（app_user_oauth）只读视图实体。
 *
 * @author tymo
 */
public class AppMemberOauth extends BaseEntity
{
    private static final long serialVersionUID = 1L;

    private Long id;
    private Long userId;
    /** 渠道：GOOGLE / APPLE / EMAIL */
    private String provider;
    /** 第三方唯一标识（后台展示时做脱敏） */
    private String providerUserId;
    private String providerEmail;
    @JsonFormat(pattern = "yyyy-MM-dd HH:mm:ss")
    private Date bindTime;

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

    public Date getBindTime()
    {
        return bindTime;
    }

    public void setBindTime(Date bindTime)
    {
        this.bindTime = bindTime;
    }
}
