package com.tymo.app.mapper;

import java.time.LocalDateTime;
import org.apache.ibatis.annotations.Param;
import com.tymo.app.domain.entity.AppUser;

/**
 * TYMO APP用户主表 数据层（C 端，与 B 端 sys_user 隔离）
 */
public interface AppUserMapper
{
    /**
     * 新增用户，成功后回填 user_id
     *
     * @param user 用户信息
     * @return 影响行数
     */
    int insert(AppUser user);

    /**
     * 按用户ID查询
     *
     * @param userId App用户ID
     * @return 用户对象，不存在返回 null
     */
    AppUser selectByUserId(@Param("userId") Long userId);

    /**
     * 按邮箱查询（入参自动 trim + 转小写，与库内统一小写口径一致，可命中 uk_app_user_email 索引）
     *
     * @param email 邮箱（大小写不敏感）
     * @return 用户对象，不存在返回 null
     */
    AppUser selectByEmail(@Param("email") String email);

    /**
     * 更新最后登录时间与IP
     *
     * @param userId        App用户ID
     * @param lastLoginIp   最后登录IP
     * @param lastLoginTime 最后登录时间
     * @return 影响行数
     */
    int updateLastLogin(@Param("userId") Long userId,
                        @Param("lastLoginIp") String lastLoginIp,
                        @Param("lastLoginTime") LocalDateTime lastLoginTime);

    /**
     * 更新密码（注册/重置密码/改密共用），同步写入 password_set_at
     *
     * @param userId         App用户ID
     * @param password       BCrypt 密文
     * @param passwordSetAt  密码设置时间
     * @param updateBy       更新者
     * @return 影响行数
     */
    int updatePassword(@Param("userId") Long userId,
                       @Param("password") String password,
                       @Param("passwordSetAt") LocalDateTime passwordSetAt,
                       @Param("updateBy") String updateBy);

    /**
     * 更新隐私政策同意状态（同意写入当前版本与同意时间；撤回时两者传 null 清空）
     *
     * @param userId            App用户ID
     * @param privacyVersion    已同意的政策版本，撤回时为 null
     * @param privacyAgreedAt   同意时间，撤回时为 null
     * @param updateBy          更新者
     * @return 影响行数
     */
    int updatePrivacyConsent(@Param("userId") Long userId,
                             @Param("privacyVersion") String privacyVersion,
                             @Param("privacyAgreedAt") LocalDateTime privacyAgreedAt,
                             @Param("updateBy") String updateBy);

    /**
     * 账号注销软删：置 del_flag='2'、deleted_at、释放邮箱唯一约束（改写为注销占位邮箱），
     * 仅处理尚未删除的账号。
     *
     * @param userId     App用户ID
     * @param email      注销占位邮箱（原邮箱为空时传 null）
     * @param deletedAt  注销时间
     * @param updateBy   更新者
     * @return 影响行数（并发重复注销时为 0）
     */
    int markDeleted(@Param("userId") Long userId,
                    @Param("email") String email,
                    @Param("deletedAt") LocalDateTime deletedAt,
                    @Param("updateBy") String updateBy);
}
