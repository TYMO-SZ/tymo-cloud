package com.tymo.app.dto.response;

import java.util.UUID;
import org.slf4j.MDC;

/**
 * C 端 App 统一响应包装。
 * <p>
 * 与 B 端管理后台的 {@code R<T>} 完全隔离：成功 code 为 "0"，业务错误为 "AUTH-1xxx"，
 * 并始终携带 traceId 便于链路追踪。
 *
 * @param <T> 业务数据类型
 * @author tymo
 */
public class ApiResponse<T>
{
    public static final String OK_CODE = "0";
    public static final String OK_MESSAGE = "OK";
    public static final String BAD_REQUEST_CODE = "BAD_REQUEST";
    public static final String NOT_FOUND_CODE = "NOT_FOUND";
    public static final String METHOD_NOT_ALLOWED_CODE = "METHOD_NOT_ALLOWED";
    public static final String INTERNAL_ERROR_CODE = "INTERNAL_ERROR";
    private static final String TRACE_ID_KEY = "traceId";

    private String code;
    private String message;
    private T data;
    private String traceId;

    public ApiResponse()
    {
    }

    public ApiResponse(String code, String message, T data, String traceId)
    {
        this.code = code;
        this.message = message;
        this.data = data;
        this.traceId = traceId;
    }

    public static <T> ApiResponse<T> ok(T data)
    {
        return new ApiResponse<>(OK_CODE, OK_MESSAGE, data, currentTraceId());
    }

    public static <T> ApiResponse<T> error(String code, String message)
    {
        return new ApiResponse<>(code, message, null, currentTraceId());
    }

    /**
     * 取当前请求的 traceId；缺失时生成短标识并写入 MDC，保证响应与日志可关联。
     */
    public static String currentTraceId()
    {
        String traceId = MDC.get(TRACE_ID_KEY);
        if (traceId == null || traceId.isBlank())
        {
            traceId = UUID.randomUUID().toString().replace("-", "").substring(0, 16);
            MDC.put(TRACE_ID_KEY, traceId);
        }
        return traceId;
    }

    public String getCode()
    {
        return code;
    }

    public void setCode(String code)
    {
        this.code = code;
    }

    public String getMessage()
    {
        return message;
    }

    public void setMessage(String message)
    {
        this.message = message;
    }

    public T getData()
    {
        return data;
    }

    public void setData(T data)
    {
        this.data = data;
    }

    public String getTraceId()
    {
        return traceId;
    }

    public void setTraceId(String traceId)
    {
        this.traceId = traceId;
    }
}
