package com.tymo.auth.form;

/**
 * 系统解锁对象
 * 
 * @author tymo
 */
public class UnLockBody
{
    /**
     * 用户密码
     */
    private String password;

    public String getPassword()
    {
        return password;
    }

    public void setPassword(String password)
    {
        this.password = password;
    }
}
