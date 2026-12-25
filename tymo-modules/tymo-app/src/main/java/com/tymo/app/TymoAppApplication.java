package com.tymo.app;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import com.tymo.common.security.annotation.EnableCustomConfig;
import com.tymo.common.security.annotation.EnableRyFeignClients;

/**
 * C 端 App 认证与用户模块
 * <p>
 * 与 B 端管理后台（tymo-system / tymo-auth）用户体系完全隔离：
 * 用户表 app_user、JWT aud、Redis 命名空间、接口前缀 /app/** 均独立。
 */
@EnableCustomConfig
@EnableRyFeignClients
@SpringBootApplication
public class TymoAppApplication
{
    public static void main(String[] args)
    {
        SpringApplication.run(TymoAppApplication.class, args);
    }
}
