package com.tymo.app.dto.request;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;

/**
 * POST /api/v1/auth/consent 请求参数。
 * <p>
 * {@code action=AGREE} 时必须提交与当前生效版本一致的 {@code policyVersion}；
 * {@code action=WITHDRAW} 提交被撤回的版本（缺省时取用户最近同意版本）。
 *
 * @author tymo
 */
public record ConsentRequest(
        @NotBlank @Size(max = 32) String policyVersion,
        @NotBlank @Pattern(regexp = "^(AGREE|WITHDRAW)$") String action)
{
}
