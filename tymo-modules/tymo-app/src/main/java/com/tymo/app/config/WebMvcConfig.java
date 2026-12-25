package com.tymo.app.config;

import org.springframework.context.annotation.Configuration;
import org.springframework.web.servlet.config.annotation.InterceptorRegistry;
import org.springframework.web.servlet.config.annotation.WebMvcConfigurer;
import com.tymo.app.security.AuthInterceptor;

/**
 * C 端 App WebMvc 配置：仅注册 C 端鉴权拦截器，不影响 B 端管理后台。
 *
 * @author tymo
 */
@Configuration
public class WebMvcConfig implements WebMvcConfigurer
{
    private final AuthInterceptor authInterceptor;

    public WebMvcConfig(AuthInterceptor authInterceptor)
    {
        this.authInterceptor = authInterceptor;
    }

    @Override
    public void addInterceptors(InterceptorRegistry registry)
    {
        registry.addInterceptor(authInterceptor)
                .addPathPatterns("/api/v1/auth/**")
                .order(-100);
    }
}
