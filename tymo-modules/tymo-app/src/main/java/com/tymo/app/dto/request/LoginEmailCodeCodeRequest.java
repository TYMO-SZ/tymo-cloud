package com.tymo.app.dto.request;

import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;

/**
 * POST /api/v1/auth/login/email-code/code 请求参数：仅向已注册用户发送登录验证码。
 *
 * @author tymo
 */
public record LoginEmailCodeCodeRequest(
        @NotBlank @Email @Size(max = 191) String email)
{
}
