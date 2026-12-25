package com.tymo.system.mapper;

import java.util.List;
import java.util.Map;
import org.apache.ibatis.annotations.Param;
import com.tymo.system.domain.AppMember;
import com.tymo.system.domain.AppMemberOauth;

/**
 * C 端 App 会员管理 Mapper
 *
 * @author tymo
 */
public interface AppMemberMapper
{
    List<AppMember> selectMemberList(AppMember member);

    AppMember selectMemberById(Long userId);

    int updateMemberStatus(@Param("userId") Long userId, @Param("status") String status, @Param("updateBy") String updateBy);

    List<AppMemberOauth> selectOauthBindings(Long userId);

    long countMembers();

    long countTodayNew();

    long countActiveToday();

    long countByStatus(@Param("status") String status);

    long countCancelled();

    long countPrivacyAgreed();

    long countOauthBound();

    List<Map<String, Object>> countByRegisterSource();

    List<Map<String, Object>> countNewTrend(@Param("days") int days);

    List<AppMember> selectRecentMembers(@Param("limit") int limit);
}
