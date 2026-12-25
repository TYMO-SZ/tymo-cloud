package com.tymo.app.support;

/**
 * 验证码邮件模板：为注册、验证码登录、重置密码分别生成主题、纯文本与 HTML 正文。
 * <p>
 * 正文包含场景说明、有效期与防钓鱼提示，禁止写入密码或令牌；动态字段统一 HTML 转义。
 *
 * @author tymo
 */
public final class VerifyCodeMailTemplate
{
    private VerifyCodeMailTemplate()
    {
    }

    public enum Scene
    {
        REGISTER("注册", "完成 TYMO App 注册", "如果您没有发起注册请求，请忽略此邮件"),
        LOGIN_BY_CODE("登录", "完成 TYMO App 验证码登录", "如果您没有尝试登录，请忽略此邮件；切勿将验证码告知他人"),
        RESET_PASSWORD("重置密码", "重置 TYMO App 登录密码", "如果您没有申请重置密码，请忽略此邮件");

        private final String label;
        private final String purpose;
        private final String antiPhishing;

        Scene(String label, String purpose, String antiPhishing)
        {
            this.label = label;
            this.purpose = purpose;
            this.antiPhishing = antiPhishing;
        }
    }

    public record MailContent(String subject, String textBody, String htmlBody)
    {
    }

    public static MailContent render(Scene scene, String code, int ttlMinutes)
    {
        if (scene == null || code == null || code.isBlank() || ttlMinutes <= 0)
        {
            throw new IllegalArgumentException("Invalid mail template arguments");
        }
        String safeCode = escapeHtml(code);
        String subject = "TYMO App " + scene.label + "验证码";
        String text = "【TYMO App】" + scene.purpose + "。\n"
                + "验证码：" + code + "\n"
                + "有效期：" + ttlMinutes + " 分钟，仅可使用一次。\n"
                + scene.antiPhishing + "。\n";
        String html = "<div style=\"font-family:Arial,sans-serif;line-height:1.6;color:#222\">"
                + "<h2>TYMO App</h2>"
                + "<p>" + escapeHtml(scene.purpose) + "。</p>"
                + "<p>验证码：<strong style=\"font-size:24px;letter-spacing:4px\">" + safeCode + "</strong></p>"
                + "<p>有效期：" + ttlMinutes + " 分钟，仅可使用一次。</p>"
                + "<p style=\"color:#666;font-size:13px\">" + escapeHtml(scene.antiPhishing) + "。</p>"
                + "</div>";
        return new MailContent(subject, text, html);
    }

    public static String escapeHtml(String value)
    {
        return value.replace("&", "&amp;")
                .replace("<", "&lt;")
                .replace(">", "&gt;")
                .replace("\"", "&quot;")
                .replace("'", "&#39;");
    }
}
