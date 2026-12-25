package com.tymo.system.service;

import java.util.List;
import java.util.Map;
import com.tymo.system.domain.AppMember;
import com.tymo.system.domain.AppMemberOauth;

/**
 * C 端 App 会员管理服务
 *
 * @author tymo
 */
public interface IAppMemberService
{
    List<AppMember> selectMemberList(AppMember member);

    AppMember selectMemberById(Long userId);

    List<AppMemberOauth> selectOauthBindings(Long userId);

    int updateMemberStatus(Long userId, String status, String updateBy);

    /** 首页 / 会员管理统计概览 */
    Map<String, Object> selectMemberStats();
}
