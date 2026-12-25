package com.tymo.app.domain;

/**
 * app_consent_log.action 取值：隐私政策同意/撤回
 */
public enum ConsentAction
{
    AGREE("AGREE"),
    WITHDRAW("WITHDRAW");

    private final String value;

    ConsentAction(String value)
    {
        this.value = value;
    }

    public String getValue()
    {
        return value;
    }
}
