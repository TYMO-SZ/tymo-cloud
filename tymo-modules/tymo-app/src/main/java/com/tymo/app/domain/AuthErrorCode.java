package com.tymo.app.domain;

import org.springframework.http.HttpStatus;

/**
 * C 端 App 认证业务错误码（AUTH-1001 ~ AUTH-1017）。
 * <p>
 * 与 B 端管理后台错误码体系隔离；所有失败登录统一走 {@link #AUTH_1001} 文案以防账号枚举。
 *
 * @author tymo
 */
public enum AuthErrorCode
{
    AUTH_1001("AUTH-1001", HttpStatus.UNAUTHORIZED, "邮箱或密码错误"),
    AUTH_1002("AUTH-1002", HttpStatus.FORBIDDEN, "账号已停用或已注销"),
    AUTH_1003("AUTH-1003", HttpStatus.FORBIDDEN, "需先同意最新隐私政策"),
    AUTH_1004("AUTH-1004", HttpStatus.BAD_REQUEST, "验证码错误或已过期"),
    AUTH_1005("AUTH-1005", HttpStatus.TOO_MANY_REQUESTS, "验证码发送过频 / 请求过于频繁"),
    AUTH_1006("AUTH-1006", HttpStatus.UNAUTHORIZED, "Refresh Token 失效或会话不存在"),
    AUTH_1007("AUTH-1007", HttpStatus.UNAUTHORIZED, "检测到令牌重放，当前设备会话已吊销"),
    AUTH_1008("AUTH-1008", HttpStatus.CONFLICT, "第三方账号与已有绑定冲突"),
    AUTH_1009("AUTH-1009", HttpStatus.UNAUTHORIZED, "Apple 授权已撤销或过期"),
    AUTH_1010("AUTH-1010", HttpStatus.TOO_MANY_REQUESTS, "连续登录失败，账号临时锁定 15 分钟"),
    AUTH_1011("AUTH-1011", HttpStatus.BAD_REQUEST, "OAuth-only 账号无密码，请使用第三方登录或先设置密码"),
    AUTH_1012("AUTH-1012", HttpStatus.NOT_FOUND, "邮箱未注册，请先注册"),
    AUTH_1013("AUTH-1013", HttpStatus.CONFLICT, "该邮箱已注册，请直接登录"),
    AUTH_1014("AUTH-1014", HttpStatus.BAD_REQUEST, "第三方登录凭证无效或已过期"),
    AUTH_1015("AUTH-1015", HttpStatus.BAD_REQUEST, "邮箱被 SES 退信/投诉标记为不可用"),
    AUTH_1016("AUTH-1016", HttpStatus.UNAUTHORIZED, "访问令牌无效或已过期"),
    AUTH_1017("AUTH-1017", HttpStatus.SERVICE_UNAVAILABLE, "邮件服务暂时不可用，请稍后重试");

    private final String code;
    private final HttpStatus httpStatus;
    private final String message;

    AuthErrorCode(String code, HttpStatus httpStatus, String message)
    {
        this.code = code;
        this.httpStatus = httpStatus;
        this.message = message;
    }

    public static AuthErrorCode fromCode(String code)
    {
        for (AuthErrorCode value : values())
        {
            if (value.code.equals(code))
            {
                return value;
            }
        }
        throw new IllegalArgumentException("Unknown AuthErrorCode: " + code);
    }

    public String getCode()
    {
        return code;
    }

    public HttpStatus getHttpStatus()
    {
        return httpStatus;
    }

    public String getMessage()
    {
        return message;
    }
}
