package com.tymo.app.controller;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import com.tymo.app.dto.request.ConsentRequest;
import com.tymo.app.dto.request.LoginEmailCodeCodeRequest;
import com.tymo.app.dto.request.LoginEmailCodeRequest;
import com.tymo.app.dto.response.ApiResponse;
import com.tymo.app.dto.response.AuthResultVO;
import com.tymo.app.dto.response.ConsentResultVO;
import com.tymo.app.security.AuthContext;
import com.tymo.app.service.AuthService;
import com.tymo.app.service.ConsentService;
import com.tymo.app.support.DeviceInfo;

/**
 * C 端 App 认证控制器（邮箱验证码登录即注册 / 隐私政策同意）。
 * <p>
 * 路由前缀 {@code /api/v1/auth}，经网关 {@code /app/**} 转发（StripPrefix=1）；
 * Controller 只做参数校验与响应包装，业务逻辑在 Service。
 *
 * @author tymo
 */
@RestController
@RequestMapping("/api/v1/auth")
public class AuthController
{
    private final AuthService authService;
    private final ConsentService consentService;

    public AuthController(AuthService authService, ConsentService consentService)
    {
        this.authService = authService;
        this.consentService = consentService;
    }

    /** POST /api/v1/auth/login/email-code/code：发送登录验证码（未注册邮箱同样允许，登录时自动注册）。 */
    @PostMapping("/login/email-code/code")
    public ApiResponse<Void> sendLoginCode(@Valid @RequestBody LoginEmailCodeCodeRequest request,
            HttpServletRequest httpRequest)
    {
        authService.sendLoginCode(request.email(),
                new DeviceInfo(null, null, null, clientIp(httpRequest)));
        return ApiResponse.ok(null);
    }

    /** POST /api/v1/auth/login/email-code：一次性验证码登录，邮箱不存在时自动注册。 */
    @PostMapping("/login/email-code")
    public ApiResponse<AuthResultVO> loginByEmailCode(@Valid @RequestBody LoginEmailCodeRequest request,
            HttpServletRequest httpRequest)
    {
        DeviceInfo device = new DeviceInfo(request.deviceOs(), request.deviceModel(),
                request.appVersion(), clientIp(httpRequest));
        return ApiResponse.ok(authService.loginByEmailCode(request, device));
    }

    /**
     * POST /api/v1/auth/consent：同意或撤回当前隐私政策（需业务 JWT，needConsent 门禁放行）。
     * AGREE 校验版本为当前生效版本；WITHDRAW 清空同意状态以停止非必要数据处理。
     */
    @PostMapping("/consent")
    public ApiResponse<ConsentResultVO> consent(@Valid @RequestBody ConsentRequest request,
            HttpServletRequest httpRequest)
    {
        DeviceInfo device = new DeviceInfo(null, null, null, clientIp(httpRequest));
        return ApiResponse.ok(consentService.consent(AuthContext.require(), request, device));
    }

    /** 取客户端 IP：优先网关写入的 X-Forwarded-For 首跳，其次 RemoteAddr。 */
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
