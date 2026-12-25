package com.tymo.gateway.service;

import java.io.IOException;
import com.tymo.common.core.exception.CaptchaException;
import com.tymo.common.core.web.domain.AjaxResult;

/**
 * 验证码处理
 *
 * @author tymo
 */
public interface ValidateCodeService
{
    /**
     * 生成验证码
     */
    public AjaxResult createCaptcha() throws IOException, CaptchaException;

    /**
     * 校验验证码
     */
    public void checkCaptcha(String key, String value) throws CaptchaException;
}
