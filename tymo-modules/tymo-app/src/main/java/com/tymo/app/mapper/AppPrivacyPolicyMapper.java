package com.tymo.app.mapper;

import com.tymo.app.domain.entity.AppPrivacyPolicy;

/**
 * App隐私政策版本表 数据层
 */
public interface AppPrivacyPolicyMapper
{
    /**
     * 查询当前生效的隐私政策版本（is_current='1'，唯一索引保证最多一条）。
     *
     * @return 当前版本，无记录时返回 null
     */
    AppPrivacyPolicy selectCurrent();
}
