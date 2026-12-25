package com.tymo.app.dto.request;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;

/**
 * POST /api/v1/auth/token/refresh 请求参数
 *
 * @param refreshToken 不透明 Refresh Token（rt_v1.{sid}.{random}）
 * @author tymo
 */
public record TokenRefreshRequest(
        @NotBlank @Size(max = 512) String refreshToken)
{
}
