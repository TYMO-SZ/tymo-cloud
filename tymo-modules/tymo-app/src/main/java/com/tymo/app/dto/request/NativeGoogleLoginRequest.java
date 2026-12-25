package com.tymo.app.dto.request;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;

/**
 * POST /api/v1/auth/oauth/google/native 请求参数（Google Sign-In SDK 原生登录）。
 * <p>
 * App 从 Google SDK 拿到 {@code idToken} 后提交给服务端验签；服务端不信任客户端传入的邮箱/昵称，
 * 全部以 id_token 内声明为准。{@code nonce} 可选；若 Google SDK 配置了 nonce，则必须回传原始值。
 *
 * @param idToken      Google SDK 返回的 id_token（JWT）
 * @param nonce        授权时传入的原始 nonce（可选）
 * @param deviceOs     设备系统（可选，用于会话设备列表）
 * @param deviceModel  设备型号（可选）
 * @param appVersion   App 版本（可选）
 * @author tymo
 */
public record NativeGoogleLoginRequest(
        @NotBlank @Size(max = 8192) String idToken,
        @Size(max = 256) String nonce,
        @Size(max = 16) String deviceOs,
        @Size(max = 128) String deviceModel,
        @Size(max = 32) String appVersion)
{
}
