package com.tymo.app.dto.response;

import com.tymo.app.domain.entity.AppUser;

/**
 * C 端用户基础信息（不含密码等敏感字段）。
 *
 * @author tymo
 */
public record UserVO(Long userId, String userNo, String email, String nickName,
                     String avatarUrl, String locale, String registerSource,
                     String privacyVersion, String status, boolean needConsent)
{
    public static UserVO from(AppUser user, boolean needConsent)
    {
        return new UserVO(user.getUserId(), user.getUserNo(), user.getEmail(), user.getNickName(),
                user.getAvatarUrl(), user.getLocale(), user.getRegisterSource(),
                user.getPrivacyVersion(), user.getStatus(), needConsent);
    }
}
