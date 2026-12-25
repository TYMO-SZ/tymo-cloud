package com.tymo.app.config;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.Map;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import com.tymo.app.domain.AuthErrorCode;
import com.tymo.app.domain.AuthException;
import com.tymo.app.dto.response.ApiResponse;
import tools.jackson.databind.ObjectMapper;

/**
 * T02/T05/T08 验收：17 个错误码的 HTTP 状态映射、统一响应序列化与敏感信息不外泄。
 *
 * @author tymo
 */
class AuthErrorCodeTest
{
    private static final Map<String, HttpStatus> EXPECTED_STATUS = Map.ofEntries(
            Map.entry("AUTH-1001", HttpStatus.UNAUTHORIZED),
            Map.entry("AUTH-1002", HttpStatus.FORBIDDEN),
            Map.entry("AUTH-1003", HttpStatus.FORBIDDEN),
            Map.entry("AUTH-1004", HttpStatus.BAD_REQUEST),
            Map.entry("AUTH-1005", HttpStatus.TOO_MANY_REQUESTS),
            Map.entry("AUTH-1006", HttpStatus.UNAUTHORIZED),
            Map.entry("AUTH-1007", HttpStatus.UNAUTHORIZED),
            Map.entry("AUTH-1008", HttpStatus.CONFLICT),
            Map.entry("AUTH-1009", HttpStatus.UNAUTHORIZED),
            Map.entry("AUTH-1010", HttpStatus.TOO_MANY_REQUESTS),
            Map.entry("AUTH-1011", HttpStatus.BAD_REQUEST),
            Map.entry("AUTH-1012", HttpStatus.NOT_FOUND),
            Map.entry("AUTH-1013", HttpStatus.CONFLICT),
            Map.entry("AUTH-1014", HttpStatus.BAD_REQUEST),
            Map.entry("AUTH-1015", HttpStatus.BAD_REQUEST),
            Map.entry("AUTH-1016", HttpStatus.UNAUTHORIZED),
            Map.entry("AUTH-1017", HttpStatus.SERVICE_UNAVAILABLE));

    private final ObjectMapper objectMapper = new ObjectMapper();
    private final GlobalExceptionHandler handler = new GlobalExceptionHandler();

    @Test
    void allAuthErrorCodesMapToExpectedHttpStatus()
    {
        assertEquals(17, AuthErrorCode.values().length);
        for (AuthErrorCode errorCode : AuthErrorCode.values())
        {
            assertEquals(EXPECTED_STATUS.get(errorCode.getCode()), errorCode.getHttpStatus(), errorCode.getCode());
            assertNotNull(errorCode.getMessage());
            assertEquals(errorCode, AuthErrorCode.fromCode(errorCode.getCode()));
        }
        assertEquals(17, EXPECTED_STATUS.size());
    }

    @Test
    void apiResponseSerializesCodeMessageDataAndTraceId() throws Exception
    {
        ApiResponse<Map<String, String>> ok = ApiResponse.ok(Map.of("userNo", "u-001"));
        String okJson = objectMapper.writeValueAsString(ok);
        assertTrue(okJson.contains("\"code\":\"0\""));
        assertTrue(okJson.contains("\"message\":\"OK\""));
        assertTrue(okJson.contains("\"data\""));
        assertTrue(okJson.contains("\"traceId\""));
        assertFalse(ok.getTraceId().isBlank());

        ApiResponse<Void> error = ApiResponse.error("AUTH-1001", "邮箱或密码错误");
        String errorJson = objectMapper.writeValueAsString(error);
        assertTrue(errorJson.contains("\"code\":\"AUTH-1001\""));
        assertTrue(errorJson.contains("\"traceId\""));
    }

    @Test
    void handlerMapsAuthExceptionAndNeverExposesRawExceptionMessage()
    {
        ResponseEntity<ApiResponse<Void>> auth = handler.handleAuthException(new AuthException(AuthErrorCode.AUTH_1001));
        assertEquals(HttpStatus.UNAUTHORIZED, auth.getStatusCode());
        assertEquals("AUTH-1001", auth.getBody().getCode());
        assertEquals(AuthErrorCode.AUTH_1001.getMessage(), auth.getBody().getMessage());
        assertNotNull(auth.getBody().getTraceId());

        ResponseEntity<ApiResponse<Void>> unexpected = handler
                .handleUnexpected(new IllegalStateException("secret=abc123 token=xyz"));
        assertEquals(HttpStatus.INTERNAL_SERVER_ERROR, unexpected.getStatusCode());
        assertEquals(ApiResponse.INTERNAL_ERROR_CODE, unexpected.getBody().getCode());
        assertEquals("服务内部错误", unexpected.getBody().getMessage());
        assertFalse(unexpected.getBody().getMessage().contains("secret"));
    }
}
