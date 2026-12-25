package com.tymo.app.controller;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import com.tymo.app.dto.request.AccountDeleteRequest;
import com.tymo.app.dto.response.ApiResponse;
import com.tymo.app.security.AuthContext;
import com.tymo.app.service.AccountService;
import com.tymo.app.support.DeviceInfo;

/**
 * C 端 App 账号控制器（T18 账号注销与身份释放）。
 * <p>
 * 路由前缀 {@code /api/v1/auth}；{@code /account/delete} 需业务 JWT，
 * 且已加入 {@code AuthInterceptor} 的 {@code needConsent=true} 豁免清单（未同意最新隐私政策仍可注销）。
 * 请求体可省略（OAuth 重新授权路径仅凭当前新会话）。
 *
 * @author tymo
 */
@RestController
@RequestMapping("/api/v1/auth/account")
public class AccountController
{
    private final AccountService accountService;

    public AccountController(AccountService accountService)
    {
        this.accountService = accountService;
    }

    /**
     * POST /api/v1/auth/account/delete：校验密码或近 5 分钟内 OAuth 重新授权后注销账号，
     * 软删账号、释放邮箱、解绑 OAuth（Apple 先 revoke）并清理全端会话。
     */
    @PostMapping("/delete")
    public ApiResponse<Void> delete(@RequestBody(required = false) @Valid AccountDeleteRequest request,
            HttpServletRequest httpRequest)
    {
        AccountDeleteRequest safeRequest = request == null ? new AccountDeleteRequest(null) : request;
        accountService.delete(AuthContext.require(), safeRequest,
                new DeviceInfo(null, null, null, clientIp(httpRequest)));
        return ApiResponse.ok(null);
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
