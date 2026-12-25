package com.tymo.app.mapper;

import java.util.List;
import org.apache.ibatis.annotations.Param;
import com.tymo.app.domain.entity.AppConsentLog;

/**
 * App隐私政策同意记录表 数据层
 * 写入统一经 AuditRecorder，业务代码不得零散手写 INSERT
 */
public interface AppConsentLogMapper
{
    /**
     * 写入一条同意/撤回记录，成功后回填 id
     *
     * @param consentLog 同意记录
     * @return 影响行数
     */
    int insert(AppConsentLog consentLog);

    /**
     * 按用户ID查询最近同意/撤回记录
     *
     * @param userId 用户ID
     * @param limit  最大返回条数
     * @return 同意记录列表（按 create_time 倒序）
     */
    List<AppConsentLog> selectByUserId(@Param("userId") Long userId, @Param("limit") int limit);

    /**
     * 查询用户某动作最近一次记录（如最近一次 AGREE）
     *
     * @param userId 用户ID
     * @param action 动作（AGREE/WITHDRAW）
     * @return 最近一条记录，无则返回 null
     */
    AppConsentLog selectLatestByUserAndAction(@Param("userId") Long userId, @Param("action") String action);
}
