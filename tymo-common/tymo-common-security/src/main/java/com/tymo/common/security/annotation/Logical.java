package com.tymo.common.security.annotation;

/**
 * 权限注解的验证模式
 * 
 * @author tymo
 *
 */
public enum Logical
{
    /**
     * 必须具有所有的元素
     */
    AND,

    /**
     * 只需具有其中一个元素
     */
    OR
}
