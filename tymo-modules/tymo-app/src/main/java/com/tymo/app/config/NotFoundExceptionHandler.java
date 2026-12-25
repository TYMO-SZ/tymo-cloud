package com.tymo.app.config;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.HttpRequestMethodNotSupportedException;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;
import org.springframework.web.servlet.NoHandlerFoundException;
import org.springframework.web.servlet.resource.NoResourceFoundException;
import com.tymo.app.dto.response.ApiResponse;

/**
 * C 端 App 404/405 统一响应处理。
 * <p>
 * 不限定 {@code basePackages}：请求未命中任何 Controller（被静态资源处理器接管）时抛出的
 * {@link NoResourceFoundException} 由框架资源处理器抛出，包限定型 Advice 匹配不到，
 * 会被 {@code tymo-common-security} 的全局 Advice 兜底返回 B 端 {@code AjaxResult} 与 HTTP 200。
 * 这里以最高优先级单独拦截，保证 C 端（含已下线的旧接口）统一返回
 * {@code {code,message,data,traceId}} 信封与正确的 404/405 状态码。
 *
 * @author tymo
 */
@RestControllerAdvice
@Order(Ordered.HIGHEST_PRECEDENCE)
public class NotFoundExceptionHandler
{
    private static final Logger log = LoggerFactory.getLogger(NotFoundExceptionHandler.class);

    @ExceptionHandler({NoResourceFoundException.class, NoHandlerFoundException.class})
    public ResponseEntity<ApiResponse<Void>> handleNotFound(Exception ex)
    {
        log.debug("No handler found: type={}, traceId={}", ex.getClass().getSimpleName(), ApiResponse.currentTraceId());
        return ResponseEntity.status(HttpStatus.NOT_FOUND)
                .body(ApiResponse.error(ApiResponse.NOT_FOUND_CODE, "接口不存在"));
    }

    @ExceptionHandler(HttpRequestMethodNotSupportedException.class)
    public ResponseEntity<ApiResponse<Void>> handleMethodNotAllowed(HttpRequestMethodNotSupportedException ex)
    {
        log.debug("Method not allowed: method={}, traceId={}", ex.getMethod(), ApiResponse.currentTraceId());
        return ResponseEntity.status(HttpStatus.METHOD_NOT_ALLOWED)
                .body(ApiResponse.error(ApiResponse.METHOD_NOT_ALLOWED_CODE, "请求方法不支持"));
    }
}
