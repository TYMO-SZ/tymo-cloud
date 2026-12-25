package com.tymo.app.security;

import java.util.Locale;
import java.util.Set;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Component;
import org.springframework.web.method.HandlerMethod;
import org.springframework.web.servlet.HandlerInterceptor;
import com.tymo.app.domain.AuthErrorCode;
import com.tymo.app.domain.AuthException;
import com.tymo.app.service.SessionService;

/**
 * C 端 App 鉴权与隐私同意门禁拦截器。
 * <p>
 * 鉴权顺序：提取 Bearer 令牌 → HS512 签名与 exp/iss/aud/typ/jti/sub/sid/ver 校验
 * → blk:{jti} / session:{sid} / ver:{uid} 会话校验 → 写入 {@link AuthContext}
 * → needConsent 门禁。任一令牌或会话失败返回 {@code AUTH-1016}（401），
 * 隐私政策未同意返回 {@code AUTH-1003}（403）。
 * <p>
 * 与 B 端 {@code AuthFilter} / {@code HeaderInterceptor} 完全隔离，仅拦截 {@code /api/v1/auth/**}。
 *
 * @author tymo
 */
@Component
public class AuthInterceptor implements HandlerInterceptor
{
    private static final String AUTH_HEADER = "Authorization";
    private static final String BEARER_PREFIX = "Bearer ";
    private static final String BASE = "/api/v1/auth";

    /** 不依赖业务 JWT 的公开端点（method + path）。 */
    private static final Set<String> PUBLIC_ENDPOINTS = Set.of(
            "POST " + BASE + "/login/email-code/code",
            "POST " + BASE + "/login/email-code",
            "POST " + BASE + "/oauth/google/native",
            "POST " + BASE + "/oauth/apple/native",
            "POST " + BASE + "/token/refresh");

    /** 需业务 JWT、但 needConsent=true 时仍放行的端点。 */
    private static final Set<String> CONSENT_EXEMPT_ENDPOINTS = Set.of(
            "POST " + BASE + "/consent",
            "POST " + BASE + "/logout",
            "POST " + BASE + "/account/delete");

    private final JwtTokenProvider jwtTokenProvider;
    private final SessionService sessionService;
    private final ConsentChecker consentChecker;

    public AuthInterceptor(JwtTokenProvider jwtTokenProvider, SessionService sessionService,
            ConsentChecker consentChecker)
    {
        this.jwtTokenProvider = jwtTokenProvider;
        this.sessionService = sessionService;
        this.consentChecker = consentChecker;
    }

    @Autowired
    public AuthInterceptor(JwtTokenProvider jwtTokenProvider, SessionService sessionService,
            ObjectProvider<ConsentChecker> consentCheckerProvider)
    {
        this(jwtTokenProvider, sessionService,
                consentCheckerProvider.getIfAvailable(() -> userId -> false));
    }

    @Override
    public boolean preHandle(HttpServletRequest request, HttpServletResponse response, Object handler)
    {
        if (!(handler instanceof HandlerMethod))
        {
            return true;
        }
        EndpointKind kind = classify(request.getMethod(), request.getRequestURI());
        if (kind == EndpointKind.PUBLIC)
        {
            return true;
        }
        try
        {
            String token = extractBearer(request.getHeader(AUTH_HEADER));
            JwtTokenProvider.AccessTokenClaims claims = jwtTokenProvider.parse(token);
            sessionService.assertSessionValid(claims);
            AuthContext.set(new AuthContext.AuthenticatedUser(
                    claims.userId(), claims.userNo(), claims.sid(), claims.jti(), claims.ver()));
            if (kind == EndpointKind.PROTECTED && consentChecker.needConsent(claims.userId()))
            {
                throw new AuthException(AuthErrorCode.AUTH_1003);
            }
            return true;
        }
        catch (RuntimeException ex)
        {
            // preHandle 抛异常时 Spring 不会调用本拦截器的 afterCompletion，须在此清理
            AuthContext.clear();
            throw ex;
        }
    }

    @Override
    public void afterCompletion(HttpServletRequest request, HttpServletResponse response,
            Object handler, Exception ex)
    {
        AuthContext.clear();
    }

    /** 路由分类：未显式声明的 /api/v1/auth/** 路径一律按需鉴权处理（fail closed）。 */
    static EndpointKind classify(String method, String uri)
    {
        String normalizedMethod = method == null ? "" : method.toUpperCase(Locale.ROOT);
        String normalizedUri = normalizeUri(uri);
        String key = normalizedMethod + " " + normalizedUri;
        if (PUBLIC_ENDPOINTS.contains(key))
        {
            return EndpointKind.PUBLIC;
        }
        if (CONSENT_EXEMPT_ENDPOINTS.contains(key))
        {
            return EndpointKind.PROTECTED_CONSENT_EXEMPT;
        }
        return EndpointKind.PROTECTED;
    }

    private static String normalizeUri(String uri)
    {
        if (uri == null || uri.length() <= 1)
        {
            return "";
        }
        int semicolon = uri.indexOf(';');
        String path = semicolon >= 0 ? uri.substring(0, semicolon) : uri;
        while (path.length() > 1 && path.endsWith("/"))
        {
            path = path.substring(0, path.length() - 1);
        }
        return path;
    }

    private static String extractBearer(String header)
    {
        if (header == null || header.length() <= BEARER_PREFIX.length()
                || !header.regionMatches(true, 0, BEARER_PREFIX, 0, BEARER_PREFIX.length()))
        {
            throw new AuthException(AuthErrorCode.AUTH_1016);
        }
        String token = header.substring(BEARER_PREFIX.length()).trim();
        if (token.isEmpty() || token.chars().anyMatch(Character::isWhitespace))
        {
            throw new AuthException(AuthErrorCode.AUTH_1016);
        }
        return token;
    }

    enum EndpointKind
    {
        PUBLIC,
        PROTECTED_CONSENT_EXEMPT,
        PROTECTED
    }
}
