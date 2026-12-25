package com.tymo.app.security;

import com.tymo.app.domain.AuthErrorCode;
import com.tymo.app.domain.AuthException;

/**
 * C 端当前请求认证上下文（线程隔离）。
 * <p>
 * 仅由 {@link AuthInterceptor} 在校验通过后写入，请求结束时必须清理，
 * 避免 Servlet 线程池复用导致身份串用。与 B 端 {@code SecurityContextHolder} 完全独立。
 *
 * @author tymo
 */
public final class AuthContext
{
    private static final ThreadLocal<AuthenticatedUser> HOLDER = new ThreadLocal<>();

    private AuthContext()
    {
    }

    public static void set(AuthenticatedUser user)
    {
        HOLDER.set(user);
    }

    public static AuthenticatedUser get()
    {
        return HOLDER.get();
    }

    /** 获取当前请求用户；未认证时抛 {@code AUTH-1016}。 */
    public static AuthenticatedUser require()
    {
        AuthenticatedUser user = HOLDER.get();
        if (user == null)
        {
            throw new AuthException(AuthErrorCode.AUTH_1016);
        }
        return user;
    }

    public static void clear()
    {
        HOLDER.remove();
    }

    public record AuthenticatedUser(long userId, String userNo, String sid, String jti, long ver)
    {
    }
}
