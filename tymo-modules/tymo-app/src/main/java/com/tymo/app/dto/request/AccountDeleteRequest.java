package com.tymo.app.dto.request;

import jakarta.validation.constraints.Size;

/**
 * POST /api/v1/auth/account/delete 请求参数（T18 账号注销）。
 * <p>
 * 敏感操作需重新验证身份，二选一：
 * <ul>
 *   <li><b>密码验证</b>：设置过密码的账号提交 {@code password}（BCrypt 校验）；</li>
 *   <li><b>OAuth 重新授权</b>：不提交密码，使用近 5 分钟内通过 Google/Apple OAuth 新建立的会话
 *       （{@code password} 留空，且当前会话 {@code loginType} 为已绑定渠道）。</li>
 * </ul>
 * 密码仅做长度上限校验，不在此暴露复杂度规则；校验失败统一返回 {@code AUTH-1001} / {@code AUTH-1011}。
 *
 * @author tymo
 */
public record AccountDeleteRequest(
        @Size(max = 128) String password)
{
}
