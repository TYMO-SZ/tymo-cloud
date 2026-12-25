package com.tymo.app.support;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import com.tymo.app.config.SesProperties;
import com.tymo.app.domain.AuthErrorCode;
import com.tymo.app.domain.AuthException;
import software.amazon.awssdk.core.exception.SdkClientException;
import software.amazon.awssdk.services.sesv2.SesV2Client;
import software.amazon.awssdk.services.sesv2.model.SendEmailRequest;
import software.amazon.awssdk.services.sesv2.model.SendEmailResponse;
import software.amazon.awssdk.services.sesv2.model.SesV2Exception;

/**
 * T08 验收：SES v2 双模板发送、requestId/MessageId 追踪、指数退避重试与不可重试错误快速失败。
 * <p>
 * 使用 Mockito 替身，不依赖真实 AWS 凭据，不触发真实发信。
 *
 * @author tymo
 */
class SesMailSenderTest
{
    private SesProperties properties;
    private SesV2Client client;
    private SesMailSender sender;

    @BeforeEach
    void setUp()
    {
        properties = new SesProperties();
        properties.setEnabled(true);
        properties.setRegion("us-east-1");
        properties.setFromAddress("noreply@tymo.app");
        properties.setFromName("TYMO");
        properties.setMaxAttempts(3);
        properties.setBaseBackoffMillis(0L);
        client = mock(SesV2Client.class);
        sender = new SesMailSender(properties, client);
    }

    @Test
    void sendBuildsDualTemplateAndReturnsIds()
    {
        when(client.sendEmail(any(SendEmailRequest.class)))
                .thenReturn(SendEmailResponse.builder().messageId("ses-msg-001").build());
        VerifyCodeMailTemplate.MailContent content =
                VerifyCodeMailTemplate.render(VerifyCodeMailTemplate.Scene.REGISTER, "123456", 5);

        SesMailSender.SendResult result = sender.send(" User@Example.COM ", content, "req-abc");

        assertEquals("req-abc", result.requestId());
        assertEquals("ses-msg-001", result.messageId());
        assertEquals(1, result.attempts());

        ArgumentCaptor<SendEmailRequest> captor = ArgumentCaptor.forClass(SendEmailRequest.class);
        verify(client, times(1)).sendEmail(captor.capture());
        SendEmailRequest request = captor.getValue();
        assertEquals("TYMO <noreply@tymo.app>", request.fromEmailAddress());
        assertEquals("user@example.com", request.destination().toAddresses().get(0));
        assertEquals("UTF-8", request.content().simple().subject().charset());
        assertTrue(request.content().simple().subject().data().contains("注册验证码"));
        assertTrue(request.content().simple().body().text().data().contains("123456"));
        assertTrue(request.content().simple().body().html().data().contains("<strong"));
        assertTrue(request.content().simple().body().html().data().contains("123456"));
        assertTrue(request.content().simple().body().text().data().contains("5 分钟"));
    }

    @Test
    void retriesTransientFailuresWithExponentialBackoff()
    {
        when(client.sendEmail(any(SendEmailRequest.class)))
                .thenThrow(SesV2Exception.builder().statusCode(500).message("internal").build())
                .thenThrow(SdkClientException.builder().message("network").build())
                .thenReturn(SendEmailResponse.builder().messageId("ses-msg-002").build());
        properties.setBaseBackoffMillis(1L);

        SesMailSender.SendResult result = sender.send("user@example.com",
                VerifyCodeMailTemplate.render(VerifyCodeMailTemplate.Scene.LOGIN_BY_CODE, "654321", 5), null);

        assertNotNull(result.requestId());
        assertEquals("ses-msg-002", result.messageId());
        assertEquals(3, result.attempts());
        verify(client, times(3)).sendEmail(any(SendEmailRequest.class));
    }

    @Test
    void failsWithAuth1017AfterMaxAttempts()
    {
        when(client.sendEmail(any(SendEmailRequest.class)))
                .thenThrow(SesV2Exception.builder().statusCode(503).message("unavailable").build());

        AuthException ex = assertThrows(AuthException.class, () -> sender.send("user@example.com",
                VerifyCodeMailTemplate.render(VerifyCodeMailTemplate.Scene.REGISTER, "111111", 5), "req-fail"));

        assertEquals(AuthErrorCode.AUTH_1017.getCode(), ex.getErrorCode().getCode());
        verify(client, times(3)).sendEmail(any(SendEmailRequest.class));
    }

    @Test
    void doesNotRetryNonRetryable4xx()
    {
        when(client.sendEmail(any(SendEmailRequest.class)))
                .thenThrow(SesV2Exception.builder().statusCode(400).message("bad request").build());

        AuthException ex = assertThrows(AuthException.class, () -> sender.send("user@example.com",
                VerifyCodeMailTemplate.render(VerifyCodeMailTemplate.Scene.RESET_PASSWORD, "222222", 5), "req-400"));

        assertEquals(AuthErrorCode.AUTH_1017.getCode(), ex.getErrorCode().getCode());
        verify(client, times(1)).sendEmail(any(SendEmailRequest.class));
    }

    @Test
    void disabledClientIsRejected()
    {
        SesMailSender disabled = new SesMailSender(properties, (SesV2Client) null);
        assertThrows(IllegalStateException.class, () -> disabled.send("user@example.com",
                VerifyCodeMailTemplate.render(VerifyCodeMailTemplate.Scene.REGISTER, "333333", 5), null));
    }

    @Test
    void templateRendersAllScenesAndEscapesHtml()
    {
        for (VerifyCodeMailTemplate.Scene scene : VerifyCodeMailTemplate.Scene.values())
        {
            VerifyCodeMailTemplate.MailContent content = VerifyCodeMailTemplate.render(scene, "999999", 10);
            assertTrue(content.subject().startsWith("TYMO App "));
            assertTrue(content.textBody().contains("999999"));
            assertTrue(content.htmlBody().contains("999999"));
            assertTrue(content.textBody().contains("仅可使用一次"));
        }
        assertEquals("&lt;script&gt;&amp;", VerifyCodeMailTemplate.escapeHtml("<script>&"));
        assertThrows(IllegalArgumentException.class,
                () -> VerifyCodeMailTemplate.render(VerifyCodeMailTemplate.Scene.REGISTER, "", 5));
    }
}
