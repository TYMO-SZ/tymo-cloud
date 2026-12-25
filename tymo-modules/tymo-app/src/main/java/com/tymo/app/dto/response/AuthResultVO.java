package com.tymo.app.dto.response;

import com.tymo.app.domain.entity.AppUser;

/**
 * 注册 / 登录成功响应：令牌对 + 用户信息。
 *
 * @author tymo
 */
public record AuthResultVO(String accessToken, String refreshToken, long expiresIn,
                           String tokenType, UserVO user)
{
    public static AuthResultVO from(AuthTokenVO tokens, AppUser user, boolean needConsent)
    {
        return new AuthResultVO(tokens.accessToken(), tokens.refreshToken(),
                tokens.expiresIn(), "Bearer", UserVO.from(user, needConsent));
    }
}
