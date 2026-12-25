package com.tymo.app.dto.request;

import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;

/**
 * POST /api/v1/auth/login/email-code 请求参数
 *
 * @author tymo
 */
public record LoginEmailCodeRequest(
        @NotBlank @Email @Size(max = 191) String email,
        @NotBlank @Pattern(regexp = "^[0-9]{6}$") String code,
        @Size(max = 16) String deviceOs,
        @Size(max = 128) String deviceModel,
        @Size(max = 32) String appVersion)
{
}
