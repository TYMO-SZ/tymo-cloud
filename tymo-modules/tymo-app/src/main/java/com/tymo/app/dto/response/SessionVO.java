package com.tymo.app.dto.response;

import java.time.Instant;

/**
 * 在线设备会话视图（T19 GET /api/v1/auth/sessions）。
 *
 * @param sid          设备会话 ID
 * @param deviceOs     设备系统
 * @param deviceModel  设备型号
 * @param appVersion   App 版本
 * @param ipaddr       登录/最近请求 IP
 * @param lastActiveAt 最近活跃时间（刷新轮换与登录时更新）
 * @param current      是否为当前请求所在设备（附加只读标记，便于 App 展示「本机」）
 * @author tymo
 */
public record SessionVO(String sid, String deviceOs, String deviceModel, String appVersion,
                        String ipaddr, Instant lastActiveAt, boolean current)
{
}
