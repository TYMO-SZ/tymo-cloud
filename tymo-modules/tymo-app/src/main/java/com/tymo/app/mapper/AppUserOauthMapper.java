package com.tymo.app.mapper;

import java.time.LocalDateTime;
import java.util.List;
import org.apache.ibatis.annotations.Param;
import com.tymo.app.domain.entity.AppUserOauth;

/**
 * App第三方账号绑定表 数据层
 */
public interface AppUserOauthMapper
{
    /**
     * 新增绑定关系，成功后回填 id
     *
     * @param oauth 绑定信息
     * @return 影响行数
     */
    int insert(AppUserOauth oauth);

    /**
     * 按主键查询
     *
     * @param id 主键
     * @return 绑定对象，不存在返回 null
     */
    AppUserOauth selectById(@Param("id") Long id);

    /**
     * 按渠道 + 第三方唯一标识查询（Google/Apple sub）
     *
     * @param provider       渠道（GOOGLE/APPLE）
     * @param providerUserId 第三方唯一标识
     * @return 绑定对象，不存在返回 null
     */
    AppUserOauth selectByProviderAndSub(@Param("provider") String provider,
                                        @Param("providerUserId") String providerUserId);

    /**
     * 按第三方邮箱查询（大小写不敏感，用于 OAuth 身份归并；一个邮箱可能对应多个渠道绑定）
     *
     * @param providerEmail 第三方返回邮箱
     * @return 绑定列表，无匹配返回空列表
     */
    List<AppUserOauth> selectByProviderEmail(@Param("providerEmail") String providerEmail);

    /**
     * 按 App 用户ID查询其全部第三方绑定（用于同渠道 sub 冲突检测与账号注销解绑）
     *
     * @param userId App用户ID
     * @return 绑定列表，无匹配返回空列表
     */
    List<AppUserOauth> selectByUserId(@Param("userId") Long userId);

    /**
     * 更新第三方邮箱（OAuth 再次登录时刷新 provider_email）
     *
     * @param id            主键
     * @param providerEmail 第三方返回邮箱
     * @param updateBy      更新者
     * @param updateTime    更新时间
     * @return 影响行数
     */
    int updateProviderEmail(@Param("id") Long id,
                            @Param("providerEmail") String providerEmail,
                            @Param("updateBy") String updateBy,
                            @Param("updateTime") LocalDateTime updateTime);

    /**
     * 更新 Apple 刷新令牌（加密后的密文，用于账号注销时调用 Apple revoke）
     *
     * @param id                主键
     * @param appleRefreshToken 加密后的刷新令牌，revoke 完成后置 null
     * @param updateBy          更新者
     * @param updateTime        更新时间
     * @return 影响行数
     */
    int updateAppleRefreshToken(@Param("id") Long id,
                                @Param("appleRefreshToken") String appleRefreshToken,
                                @Param("updateBy") String updateBy,
                                @Param("updateTime") LocalDateTime updateTime);

    /**
     * 账号注销时解绑该用户全部第三方账号（释放 (provider, provider_user_id) 唯一约束）
     *
     * @param userId App用户ID
     * @return 影响行数
     */
    int deleteByUserId(@Param("userId") Long userId);
}
