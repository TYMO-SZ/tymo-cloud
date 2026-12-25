package com.tymo.app.config;

import jakarta.validation.ConstraintViolationException;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.http.converter.HttpMessageNotReadableException;
import org.springframework.validation.BindException;
import org.springframework.web.bind.MethodArgumentNotValidException;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;
import com.tymo.app.domain.AuthException;
import com.tymo.app.dto.response.ApiResponse;

/**
 * C 端 App 全局异常处理器。
 * <p>
 * 通过 {@code basePackages} 限定仅作用于 {@code com.tymo.app}，不影响 B 端管理后台；
 * 日志与响应均不输出密码、验证码、令牌等敏感信息。
 *
 * @author tymo
 */
@RestControllerAdvice(basePackages = "com.tymo.app")
public class GlobalExceptionHandler
{
    private static final Logger log = LoggerFactory.getLogger(GlobalExceptionHandler.class);

    @ExceptionHandler(AuthException.class)
    public ResponseEntity<ApiResponse<Void>> handleAuthException(AuthException ex)
    {
        return ResponseEntity.status(ex.getErrorCode().getHttpStatus())
                .body(ApiResponse.error(ex.getErrorCode().getCode(), ex.getMessage()));
    }

    @ExceptionHandler({MethodArgumentNotValidException.class, ConstraintViolationException.class,
            BindException.class, HttpMessageNotReadableException.class})
    public ResponseEntity<ApiResponse<Void>> handleBadRequest(Exception ex)
    {
        log.debug("Bad request: type={}, traceId={}", ex.getClass().getSimpleName(), ApiResponse.currentTraceId());
        return ResponseEntity.status(HttpStatus.BAD_REQUEST)
                .body(ApiResponse.error(ApiResponse.BAD_REQUEST_CODE, "请求参数不合法"));
    }

    @ExceptionHandler(IllegalArgumentException.class)
    public ResponseEntity<ApiResponse<Void>> handleIllegalArgument(IllegalArgumentException ex)
    {
        log.debug("Invalid argument: type={}, traceId={}", ex.getClass().getSimpleName(),
                ApiResponse.currentTraceId());
        return ResponseEntity.status(HttpStatus.BAD_REQUEST)
                .body(ApiResponse.error(ApiResponse.BAD_REQUEST_CODE, "请求参数不合法"));
    }

    @ExceptionHandler(Exception.class)
    public ResponseEntity<ApiResponse<Void>> handleUnexpected(Exception ex)
    {
        log.error("Internal error: type={}, traceId={}", ex.getClass().getSimpleName(), ApiResponse.currentTraceId());
        return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR)
                .body(ApiResponse.error(ApiResponse.INTERNAL_ERROR_CODE, "服务内部错误"));
    }
}
