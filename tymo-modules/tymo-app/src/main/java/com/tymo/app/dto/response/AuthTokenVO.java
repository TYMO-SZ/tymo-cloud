package com.tymo.app.dto.response;

/**
 * 登录 / 注册 / 刷新成功后返回的令牌对（JSON 字段与接口契约一致：{@code expiresIn} 秒）。
 *
 * @param accessToken JWT Access Token（2h）
 * @param refreshToken 不透明 Refresh Token（30d 滑动，轮换使用）
 * @param expiresIn   Access Token 剩余有效期（秒）
 * @param sid         设备会话 ID
 * @author tymo
 */
public record AuthTokenVO(String accessToken, String refreshToken, long expiresIn, String sid)
{
}
