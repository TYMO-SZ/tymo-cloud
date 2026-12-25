package com.tymo.app.dto.response;

import java.time.LocalDateTime;

/**
 * POST /api/v1/auth/consent 响应：同意后返回当前生效版本与同意时间；
 * 撤回后两者为 null（需重新同意最新政策）。
 *
 * @author tymo
 */
public record ConsentResultVO(String privacyVersion, LocalDateTime privacyAgreedAt)
{
}
