package com.tymo.app.mapper;

import java.util.List;
import org.apache.ibatis.annotations.Param;
import com.tymo.app.domain.entity.AppAuthLog;

/**
 * App登录与注册审计表 数据层
 * 写入统一经 AuditRecorder，业务代码不得零散手写 INSERT
 */
public interface AppAuthLogMapper
{
    /**
     * 写入一条审计日志，成功后回填 id
     *
     * @param authLog 审计日志
     * @return 影响行数
     */
    int insert(AppAuthLog authLog);

    /**
     * 按用户ID查询最近审计记录（运营/客服追溯）
     *
     * @param userId 用户ID
     * @param limit  最大返回条数
     * @return 审计列表（按 login_time 倒序）
     */
    List<AppAuthLog> selectByUserId(@Param("userId") Long userId, @Param("limit") int limit);

    /**
     * 按登录标识查询最近审计记录
     *
     * @param identifier 邮箱或第三方 sub（大小写不敏感）
     * @param limit      最大返回条数
     * @return 审计列表（按 login_time 倒序）
     */
    List<AppAuthLog> selectByIdentifier(@Param("identifier") String identifier, @Param("limit") int limit);
}
