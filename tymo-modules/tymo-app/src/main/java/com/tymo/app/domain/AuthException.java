package com.tymo.app.domain;

/**
 * C 端 App 认证统一业务异常。
 * <p>
 * 对外只暴露 {@link AuthErrorCode} 的 code 与非敏感文案；构造时自定义 message 禁止包含
 * 密码、验证码、Access/Refresh Token、apple_refresh_token 等敏感信息。
 *
 * @author tymo
 */
public class AuthException extends RuntimeException
{
    private static final long serialVersionUID = 1L;

    private final AuthErrorCode errorCode;

    public AuthException(AuthErrorCode errorCode)
    {
        super(errorCode.getMessage());
        this.errorCode = errorCode;
    }

    public AuthException(AuthErrorCode errorCode, String message)
    {
        super(message);
        this.errorCode = errorCode;
    }

    public AuthException(AuthErrorCode errorCode, String message, Throwable cause)
    {
        super(message, cause);
        this.errorCode = errorCode;
    }

    public AuthErrorCode getErrorCode()
    {
        return errorCode;
    }
}
