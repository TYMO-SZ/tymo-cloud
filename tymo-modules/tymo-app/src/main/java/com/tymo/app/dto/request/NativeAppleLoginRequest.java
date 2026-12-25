package com.tymo.app.dto.request;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;

/**
 * POST /api/v1/auth/oauth/apple/native 请求参数（Sign in with Apple 原生 SDK 登录）。
 * <p>
 * App 需提交 {@code identityToken} 与 {@code authorizationCode}：服务端验签 identityToken，
 * 并用 authorizationCode 向 Apple 换取 refresh_token（用于账号注销时调用 Apple revoke）。
 * {@code nonce} 为授权请求中传入的原始 nonce（Apple SDK 内部传 SHA-256 哈希，服务端按约定哈希后比对）；
 * {@code fullName} 仅首次授权时 Apple 会返回给 App，由 App 透传用于昵称。
 *
 * @param identityToken     Apple SDK 返回的 identityToken（JWT）
 * @param authorizationCode Apple SDK 返回的授权码（一次性）
 * @param fullName          首次授权昵称（可选）
 * @param nonce             授权时传入的原始 nonce（可选）
 * @param deviceOs          设备系统（可选）
 * @param deviceModel       设备型号（可选）
 * @param appVersion        App 版本（可选）
 * @author tymo
 */
public record NativeAppleLoginRequest(
        @NotBlank @Size(max = 8192) String identityToken,
        @NotBlank @Size(max = 4096) String authorizationCode,
        @Size(max = 128) String fullName,
        @Size(max = 256) String nonce,
        @Size(max = 16) String deviceOs,
        @Size(max = 128) String deviceModel,
        @Size(max = 32) String appVersion)
{
}
