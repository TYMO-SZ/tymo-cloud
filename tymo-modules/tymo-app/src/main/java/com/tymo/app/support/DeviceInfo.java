package com.tymo.app.support;

/**
 * 认证请求携带的设备信息（用于 app_auth_log 审计与会话展示）
 */
public record DeviceInfo(String deviceOs, String deviceModel, String appVersion, String ipaddr)
{
    public static DeviceInfo empty()
    {
        return new DeviceInfo(null, null, null, null);
    }
}
