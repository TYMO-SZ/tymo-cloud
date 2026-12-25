package com.tymo.app.mapper;

import java.util.List;
import org.apache.ibatis.annotations.Param;
import com.tymo.app.domain.entity.AppEmailSendLog;

/**
 * App 邮件发送审计表 数据层。
 * <p>
 * 每次发信由 {@code EmailCodeService} 写入；退信/投诉由 {@code SnsBounceHandler} 标记。
 *
 * @author tymo
 */
public interface AppEmailSendLogMapper
{
    /** 写入一条发信记录，成功后回填 id。 */
    int insert(AppEmailSendLog log);

    /**
     * 将指定邮箱近期的成功发送记录标记为失败（硬退信/投诉）。
     *
     * @param email  已规范化邮箱
     * @param reason 标记原因（如 SNS_BOUNCE / SNS_COMPLAINT）
     * @return 影响行数
     */
    int markBounced(@Param("email") String email, @Param("reason") String reason);

    /** 按邮箱查询最近发信记录（运营/客服追溯与测试断言）。 */
    List<AppEmailSendLog> selectByEmail(@Param("email") String email, @Param("limit") int limit);
}
