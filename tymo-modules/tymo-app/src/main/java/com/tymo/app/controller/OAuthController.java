package com.tymo.app.controller;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import com.tymo.app.dto.request.NativeAppleLoginRequest;
import com.tymo.app.dto.request.NativeGoogleLoginRequest;
import com.tymo.app.dto.response.ApiResponse;
import com.tymo.app.dto.response.AuthResultVO;
import com.tymo.app.service.OAuthLoginService;
import com.tymo.app.support.DeviceInfo;

/**
 * C 端 App 原生 SDK OAuth 登录控制器（Google Sign-In / Sign in with Apple）。
 * <p>
 * 两个端点均为公开端点（由 {@code AuthInterceptor} 显式放行），不使用浏览器回调、
 * state/PKCE 与一次性 ticket：App 直接把原生 SDK 返回的凭证提交给服务端验签后换取本站令牌。
 *
 * @author tymo
 */
@RestController
@RequestMapping("/api/v1/auth/oauth")
public class OAuthController
{
    private final OAuthLoginService oauthLoginService;

    public OAuthController(OAuthLoginService oauthLoginService)
    {
        this.oauthLoginService = oauthLoginService;
    }

    /** POST /api/v1/auth/oauth/google/native：Google SDK idToken 登录。 */
    @PostMapping("/google/native")
    public ApiResponse<AuthResultVO> googleNative(@Valid @RequestBody NativeGoogleLoginRequest request,
            HttpServletRequest httpRequest)
    {
        DeviceInfo device = new DeviceInfo(request.deviceOs(), request.deviceModel(),
                request.appVersion(), clientIp(httpRequest));
        return ApiResponse.ok(oauthLoginService.loginWithGoogle(request.idToken(), request.nonce(), device));
    }

    /** POST /api/v1/auth/oauth/apple/native：Apple SDK identityToken + authorizationCode 登录。 */
    @PostMapping("/apple/native")
    public ApiResponse<AuthResultVO> appleNative(@Valid @RequestBody NativeAppleLoginRequest request,
            HttpServletRequest httpRequest)
    {
        DeviceInfo device = new DeviceInfo(request.deviceOs(), request.deviceModel(),
                request.appVersion(), clientIp(httpRequest));
        return ApiResponse.ok(oauthLoginService.loginWithApple(request.identityToken(),
                request.authorizationCode(), request.fullName(), request.nonce(), device));
    }

    private static String clientIp(HttpServletRequest request)
    {
        String forwarded = request.getHeader("X-Forwarded-For");
        if (forwarded != null && !forwarded.isBlank())
        {
            String first = forwarded.split(",", 2)[0].trim();
            if (!first.isEmpty())
            {
                return first.substring(0, Math.min(64, first.length()));
            }
        }
        String remote = request.getRemoteAddr();
        return remote == null || remote.isBlank()
                ? null : remote.substring(0, Math.min(64, remote.length()));
    }
}
