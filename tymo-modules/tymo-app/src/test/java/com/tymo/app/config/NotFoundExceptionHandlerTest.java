package com.tymo.app.config;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;
import org.springframework.http.HttpMethod;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.HttpRequestMethodNotSupportedException;
import org.springframework.web.servlet.resource.NoResourceFoundException;
import com.tymo.app.dto.response.ApiResponse;

/**
 * 404/405 统一响应单元测试：已下线接口与未知路径必须返回 C 端信封与正确状态码。
 */
class NotFoundExceptionHandlerTest
{
    private final NotFoundExceptionHandler handler = new NotFoundExceptionHandler();

    @Test
    void removedEndpointReturnsNotFoundEnvelope()
    {
        ResponseEntity<ApiResponse<Void>> resp = handler.handleNotFound(
                new NoResourceFoundException(HttpMethod.POST, "api/v1/auth/register", "api/v1/auth/register"));

        assertEquals(HttpStatus.NOT_FOUND, resp.getStatusCode());
        assertNotNull(resp.getBody());
        assertEquals(ApiResponse.NOT_FOUND_CODE, resp.getBody().getCode());
        assertEquals("接口不存在", resp.getBody().getMessage());
        assertTrue(resp.getBody().getTraceId() != null && !resp.getBody().getTraceId().isBlank());
    }

    @Test
    void wrongMethodReturnsMethodNotAllowedEnvelope()
    {
        ResponseEntity<ApiResponse<Void>> resp = handler.handleMethodNotAllowed(
                new HttpRequestMethodNotSupportedException("PUT"));

        assertEquals(HttpStatus.METHOD_NOT_ALLOWED, resp.getStatusCode());
        assertNotNull(resp.getBody());
        assertEquals(ApiResponse.METHOD_NOT_ALLOWED_CODE, resp.getBody().getCode());
        assertEquals("请求方法不支持", resp.getBody().getMessage());
    }
}
