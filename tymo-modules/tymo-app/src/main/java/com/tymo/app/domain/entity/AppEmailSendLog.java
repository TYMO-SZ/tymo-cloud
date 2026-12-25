package com.tymo.app.domain.entity;

import java.io.Serializable;
import java.time.LocalDateTime;

/**
 * App 邮件发送审计表 {@code app_email_send_log} 对应实体。
 * <p>
 * 记录每次验证码邮件的发送场景、结果、追踪 ID 与时间；退信/投诉由
 * {@code SnsBounceHandler} 将对应记录标记为失败并写明原因。
 *
 * @author tymo
 */
public class AppEmailSendLog implements Serializable
{
    private static final long serialVersionUID = 1L;

    private Long id;
    private String email;
    private String scene;
    private String ipaddr;
    /** 0=成功，1=失败（含退信/投诉标记） */
    private String status;
    private String failReason;
    private LocalDateTime sendTime;
    /** 请求追踪 ID，关联 SES 发信链路 */
    private String requestId;

    public Long getId()
    {
        return id;
    }

    public void setId(Long id)
    {
        this.id = id;
    }

    public String getEmail()
    {
        return email;
    }

    public void setEmail(String email)
    {
        this.email = email;
    }

    public String getScene()
    {
        return scene;
    }

    public void setScene(String scene)
    {
        this.scene = scene;
    }

    public String getIpaddr()
    {
        return ipaddr;
    }

    public void setIpaddr(String ipaddr)
    {
        this.ipaddr = ipaddr;
    }

    public String getStatus()
    {
        return status;
    }

    public void setStatus(String status)
    {
        this.status = status;
    }

    public String getFailReason()
    {
        return failReason;
    }

    public void setFailReason(String failReason)
    {
        this.failReason = failReason;
    }

    public LocalDateTime getSendTime()
    {
        return sendTime;
    }

    public void setSendTime(LocalDateTime sendTime)
    {
        this.sendTime = sendTime;
    }

    public String getRequestId()
    {
        return requestId;
    }

    public void setRequestId(String requestId)
    {
        this.requestId = requestId;
    }

    @Override
    public String toString()
    {
        return "AppEmailSendLog{id=" + id + ", scene='" + scene + "', status='" + status
                + "', failReason='" + failReason + "', requestId='" + requestId + "'}";
    }
}
