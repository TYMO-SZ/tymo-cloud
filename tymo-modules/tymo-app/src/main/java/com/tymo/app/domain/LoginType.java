package com.tymo.app.domain;

/**
 * app_auth_log.login_type 取值：动作/渠道
 * 与 ry_cloud.app_auth_log 字段注释一致
 */
public enum LoginType
{
    EMAIL("EMAIL"),
    GOOGLE("GOOGLE"),
    APPLE("APPLE"),
    LOGOUT("LOGOUT"),
    REGISTER("REGISTER"),
    DELETE("DELETE");

    private final String value;

    LoginType(String value)
    {
        this.value = value;
    }

    public String getValue()
    {
        return value;
    }
}
