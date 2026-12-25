package com.tymo.app.domain.entity;

import java.io.Serial;
import java.io.Serializable;
import java.time.LocalDateTime;

/**
 * App登录与注册审计表 app_auth_log
 * 字段与 ry_cloud.public.app_auth_log 一一对应
 */
public class AppAuthLog implements Serializable
{
    @Serial
    private static final long serialVersionUID = 1L;

    /** 主键 */
    private Long id;

    /** App用户ID（失败时可能为空） */
    private Long userId;

    /** 动作/渠道（EMAIL/GOOGLE/APPLE/LOGOUT/REGISTER/DELETE） */
    private String loginType;

    /** 登录标识（邮箱或第三方sub） */
    private String identifier;

    /** IP地址 */
    private String ipaddr;

    /** 设备系统（IOS/ANDROID/WEB） */
    private String deviceOs;

    /** 设备型号 */
    private String deviceModel;

    /** App版本 */
    private String appVersion;

    /** 结果（0成功 1失败） */
    private String status;

    /** 失败原因（仅允许错误码，禁止密码/验证码明文） */
    private String failReason;

    /** 发生时间 */
    private LocalDateTime loginTime;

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

    public String getLoginType()
    {
        return loginType;
    }

    public void setLoginType(String loginType)
    {
        this.loginType = loginType;
    }

    public String getIdentifier()
    {
        return identifier;
    }

    public void setIdentifier(String identifier)
    {
        this.identifier = identifier;
    }

    public String getIpaddr()
    {
        return ipaddr;
    }

    public void setIpaddr(String ipaddr)
    {
        this.ipaddr = ipaddr;
    }

    public String getDeviceOs()
    {
        return deviceOs;
    }

    public void setDeviceOs(String deviceOs)
    {
        this.deviceOs = deviceOs;
    }

    public String getDeviceModel()
    {
        return deviceModel;
    }

    public void setDeviceModel(String deviceModel)
    {
        this.deviceModel = deviceModel;
    }

    public String getAppVersion()
    {
        return appVersion;
    }

    public void setAppVersion(String appVersion)
    {
        this.appVersion = appVersion;
    }

    public String getStatus()
    {
        return status;
    }

    public void setStatus(String status)
    {
        this.status = status;
    }

    public String getFailReason()
    {
        return failReason;
    }

    public void setFailReason(String failReason)
    {
        this.failReason = failReason;
    }

    public LocalDateTime getLoginTime()
    {
        return loginTime;
    }

    public void setLoginTime(LocalDateTime loginTime)
    {
        this.loginTime = loginTime;
    }
}
