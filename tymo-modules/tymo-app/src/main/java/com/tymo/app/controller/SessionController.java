package com.tymo.app.controller;

import java.util.List;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import com.tymo.app.dto.request.TokenRefreshRequest;
import com.tymo.app.dto.response.ApiResponse;
import com.tymo.app.dto.response.AuthTokenVO;
import com.tymo.app.dto.response.SessionVO;
import com.tymo.app.dto.response.UserVO;
import com.tymo.app.security.AuthContext;
import com.tymo.app.service.AuthService;
import com.tymo.app.service.SessionService;
import com.tymo.app.support.DeviceInfo;

/**
 * C 端 App 会话控制器（T13：令牌刷新、登出与当前用户；T19：在线设备列表与踢出指定设备）。
 * <p>
 * 路由前缀 {@code /api/v1/auth}；{@code /token/refresh} 为公开端点（凭 Refresh Token 鉴权），
 * {@code /logout}、{@code /me}、{@code GET /sessions} 与 {@code DELETE /sessions/{sid}} 需经
 * {@code AuthInterceptor} 校验业务 JWT（未同意最新隐私政策时同样受门禁拦截）。
 *
 * @author tymo
 */
@RestController
@RequestMapping("/api/v1/auth")
public class SessionController
{
    private final SessionService sessionService;
    private final AuthService authService;

    public SessionController(SessionService sessionService, AuthService authService)
    {
        this.sessionService = sessionService;
        this.authService = authService;
    }

    /** POST /api/v1/auth/token/refresh：轮换 Refresh Token 并签发新 Access Token。 */
    @PostMapping("/token/refresh")
    public ApiResponse<AuthTokenVO> refresh(@Valid @RequestBody TokenRefreshRequest request)
    {
        return ApiResponse.ok(sessionService.refresh(request.refreshToken()));
    }

    /** POST /api/v1/auth/logout：仅清理当前设备会话并写审计。 */
    @PostMapping("/logout")
    public ApiResponse<Void> logout(HttpServletRequest httpRequest)
    {
        authService.logout(AuthContext.require(),
                new DeviceInfo(null, null, null, clientIp(httpRequest)));
        return ApiResponse.ok(null);
    }

    /** GET /api/v1/auth/me：返回当前用户资料与 needConsent 标记。 */
    @GetMapping("/me")
    public ApiResponse<UserVO> me()
    {
        return ApiResponse.ok(authService.me(AuthContext.require().userId()));
    }

    /** GET /api/v1/auth/sessions：当前用户全部在线设备（按最近活跃时间倒序）。 */
    @GetMapping("/sessions")
    public ApiResponse<List<SessionVO>> sessions()
    {
        AuthContext.AuthenticatedUser auth = AuthContext.require();
        return ApiResponse.ok(sessionService.listSessions(auth.userId(), auth.sid()));
    }

    /** DELETE /api/v1/auth/sessions/{sid}：校验归属后踢出指定设备（仅清该设备会话并拉黑其访问令牌）。 */
    @DeleteMapping("/sessions/{sid}")
    public ApiResponse<Void> kick(@PathVariable("sid") String sid, HttpServletRequest httpRequest)
    {
        authService.kickDevice(AuthContext.require(), sid,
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
