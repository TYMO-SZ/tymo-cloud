package com.tymo.system.service.impl;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;
import com.tymo.common.core.exception.ServiceException;
import com.tymo.system.domain.AppMember;
import com.tymo.system.domain.AppMemberOauth;
import com.tymo.system.mapper.AppMemberMapper;
import com.tymo.system.service.IAppMemberService;

/**
 * C 端 App 会员管理实现
 *
 * @author tymo
 */
@Service
public class AppMemberServiceImpl implements IAppMemberService
{
    /** 近 N 日新增趋势天数 */
    private static final int TREND_DAYS = 7;

    /** 首页最近注册会员展示条数 */
    private static final int RECENT_LIMIT = 5;

    @Autowired
    private AppMemberMapper appMemberMapper;

    @Override
    public List<AppMember> selectMemberList(AppMember member)
    {
        return appMemberMapper.selectMemberList(member);
    }

    @Override
    public AppMember selectMemberById(Long userId)
    {
        return appMemberMapper.selectMemberById(userId);
    }

    @Override
    public List<AppMemberOauth> selectOauthBindings(Long userId)
    {
        return appMemberMapper.selectOauthBindings(userId);
    }

    @Override
    public int updateMemberStatus(Long userId, String status, String updateBy)
    {
        if (userId == null)
        {
            throw new ServiceException("会员ID不能为空");
        }
        if (!"0".equals(status) && !"1".equals(status))
        {
            throw new ServiceException("状态只允许 0（正常）或 1（停用）");
        }
        if (selectMemberById(userId) == null)
        {
            throw new ServiceException("会员不存在或已注销");
        }
        return appMemberMapper.updateMemberStatus(userId, status, updateBy);
    }

    @Override
    public Map<String, Object> selectMemberStats()
    {
        Map<String, Object> stats = new LinkedHashMap<>();
        stats.put("total", appMemberMapper.countMembers());
        stats.put("todayNew", appMemberMapper.countTodayNew());
        stats.put("activeToday", appMemberMapper.countActiveToday());
        stats.put("normal", appMemberMapper.countByStatus("0"));
        stats.put("disabled", appMemberMapper.countByStatus("1"));
        stats.put("cancelled", appMemberMapper.countCancelled());
        stats.put("privacyAgreed", appMemberMapper.countPrivacyAgreed());
        stats.put("oauthBound", appMemberMapper.countOauthBound());
        stats.put("bySource", appMemberMapper.countByRegisterSource());
        stats.put("trend", appMemberMapper.countNewTrend(TREND_DAYS));
        stats.put("recentMembers", appMemberMapper.selectRecentMembers(RECENT_LIMIT));
        return stats;
    }
}
