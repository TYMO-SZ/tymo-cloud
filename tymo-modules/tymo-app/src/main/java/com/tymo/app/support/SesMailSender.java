package com.tymo.app.support;

import java.util.Locale;
import java.util.UUID;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Component;
import com.tymo.app.config.SesProperties;
import com.tymo.app.domain.AuthErrorCode;
import com.tymo.app.domain.AuthException;
import software.amazon.awssdk.core.exception.SdkClientException;
import software.amazon.awssdk.services.sesv2.SesV2Client;
import software.amazon.awssdk.services.sesv2.model.Body;
import software.amazon.awssdk.services.sesv2.model.Content;
import software.amazon.awssdk.services.sesv2.model.Destination;
import software.amazon.awssdk.services.sesv2.model.EmailContent;
import software.amazon.awssdk.services.sesv2.model.Message;
import software.amazon.awssdk.services.sesv2.model.SendEmailRequest;
import software.amazon.awssdk.services.sesv2.model.SendEmailResponse;
import software.amazon.awssdk.services.sesv2.model.SesV2Exception;

/**
 * 基于 AWS SES v2 的验证码邮件发送组件。
 * <p>
 * - 每次发送生成/透传 {@code requestId}，返回 SES {@code MessageId} 供 {@code app_email_send_log} 回填追踪；
 * - 可重试故障（5xx / 429 / 网络异常）按指数退避最多尝试 {@code maxAttempts} 次（默认 3 次）；
 * - 4xx 业务拒绝不重试；所有失败统一转 {@code AUTH-1017}，日志不输出验证码或邮件正文。
 *
 * @author tymo
 */
@Component
public class SesMailSender
{
    private static final Logger log = LoggerFactory.getLogger(SesMailSender.class);
    private static final String CHARSET = "UTF-8";

    private final SesProperties properties;
    private final SesV2Client client;

    public SesMailSender(SesProperties properties, SesV2Client client)
    {
        this.properties = properties;
        this.client = client;
    }

    @Autowired
    public SesMailSender(SesProperties properties, ObjectProvider<SesV2Client> clientProvider)
    {
        this(properties, clientProvider.getIfAvailable());
    }

    public record SendResult(String requestId, String messageId, int attempts)
    {
    }

    public SendResult send(String toEmail, VerifyCodeMailTemplate.MailContent content, String requestId)
    {
        if (client == null)
        {
            throw new IllegalStateException("AWS SES is disabled; set AUTH_SES_ENABLED=true and credentials to send mail");
        }
        if (toEmail == null || toEmail.isBlank() || content == null)
        {
            throw new IllegalArgumentException("Recipient and mail content are required");
        }
        String traceId = (requestId == null || requestId.isBlank())
                ? UUID.randomUUID().toString().replace("-", "")
                : requestId;

        SendEmailRequest request = buildRequest(toEmail.trim().toLowerCase(Locale.ROOT), content);
        int maxAttempts = Math.max(1, properties.getMaxAttempts());
        for (int attempt = 1; attempt <= maxAttempts; attempt++)
        {
            try
            {
                SendEmailResponse response = client.sendEmail(request);
                return new SendResult(traceId, response.messageId(), attempt);
            }
            catch (SesV2Exception ex)
            {
                int status = ex.statusCode();
                boolean retryable = status >= 500 || status == 429;
                log.warn("SES send failed: requestId={}, attempt={}, status={}, type={}",
                        traceId, attempt, status, ex.getClass().getSimpleName());
                if (!retryable || attempt == maxAttempts)
                {
                    throw new AuthException(AuthErrorCode.AUTH_1017);
                }
                backoff(attempt);
            }
            catch (SdkClientException ex)
            {
                log.warn("SES transport failure: requestId={}, attempt={}, type={}",
                        traceId, attempt, ex.getClass().getSimpleName());
                if (attempt == maxAttempts)
                {
                    throw new AuthException(AuthErrorCode.AUTH_1017);
                }
                backoff(attempt);
            }
        }
        throw new AuthException(AuthErrorCode.AUTH_1017);
    }

    private SendEmailRequest buildRequest(String toEmail, VerifyCodeMailTemplate.MailContent content)
    {
        String from = properties.getFromName() == null || properties.getFromName().isBlank()
                ? properties.getFromAddress()
                : properties.getFromName() + " <" + properties.getFromAddress() + ">";
        return SendEmailRequest.builder()
                .fromEmailAddress(from)
                .destination(Destination.builder().toAddresses(toEmail).build())
                .content(EmailContent.builder()
                        .simple(Message.builder()
                                .subject(charset(content.subject()))
                                .body(Body.builder()
                                        .text(charset(content.textBody()))
                                        .html(charset(content.htmlBody()))
                                        .build())
                                .build())
                        .build())
                .build();
    }

    private static Content charset(String data)
    {
        return Content.builder().data(data).charset(CHARSET).build();
    }

    private void backoff(int attempt)
    {
        long delay = properties.getBaseBackoffMillis() * (1L << (attempt - 1));
        if (delay <= 0)
        {
            return;
        }
        try
        {
            Thread.sleep(delay);
        }
        catch (InterruptedException ex)
        {
            Thread.currentThread().interrupt();
            throw new AuthException(AuthErrorCode.AUTH_1017);
        }
    }
}
