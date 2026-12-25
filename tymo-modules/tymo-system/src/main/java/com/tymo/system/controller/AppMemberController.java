package com.tymo.system.controller;

import java.util.HashMap;
import java.util.List;
import java.util.Map;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import com.tymo.common.core.utils.StringUtils;
import com.tymo.common.core.web.controller.BaseController;
import com.tymo.common.core.web.domain.AjaxResult;
import com.tymo.common.core.web.page.TableDataInfo;
import com.tymo.common.log.annotation.Log;
import com.tymo.common.log.enums.BusinessType;
import com.tymo.common.security.annotation.RequiresPermissions;
import com.tymo.common.security.utils.SecurityUtils;
import com.tymo.system.domain.AppMember;
import com.tymo.system.domain.AppMemberOauth;
import com.tymo.system.service.IAppMemberService;

/**
 * C 端 App 会员管理（与 B 端 sys_user 完全隔离，仅读取 app_user 并允许启停）
 *
 * @author tymo
 */
@RestController
@RequestMapping("/member")
public class AppMemberController extends BaseController
{
    @Autowired
    private IAppMemberService appMemberService;

    /** 查询会员列表 */
    @RequiresPermissions("system:member:list")
    @GetMapping("/list")
    public TableDataInfo list(AppMember member)
    {
        startPage();
        List<AppMember> list = appMemberService.selectMemberList(member);
        return getDataTable(list);
    }

    /** 会员统计概览（首页 / 会员页共用） */
    @RequiresPermissions("system:member:list")
    @GetMapping("/stats")
    public AjaxResult stats()
    {
        return success(appMemberService.selectMemberStats());
    }

    /** 查询会员详情与第三方绑定 */
    @RequiresPermissions("system:member:query")
    @GetMapping("/{userId}")
    public AjaxResult getInfo(@PathVariable Long userId)
    {
        AppMember member = appMemberService.selectMemberById(userId);
        if (member == null)
        {
            return error("会员不存在或已注销");
        }
        List<AppMemberOauth> bindings = appMemberService.selectOauthBindings(userId);
        bindings.forEach(binding -> binding.setProviderUserId(mask(binding.getProviderUserId())));
        Map<String, Object> data = new HashMap<>(2);
        data.put("member", member);
        data.put("oauthBindings", bindings);
        return success(data);
    }

    /** 启用 / 停用会员 */
    @RequiresPermissions("system:member:edit")
    @Log(title = "会员管理", businessType = BusinessType.UPDATE)
    @PutMapping("/status")
    public AjaxResult changeStatus(@RequestBody AppMember member)
    {
        return toAjax(appMemberService.updateMemberStatus(member.getUserId(), member.getStatus(), SecurityUtils.getUsername()));
    }

    private static String mask(String value)
    {
        if (StringUtils.isEmpty(value))
        {
            return value;
        }
        if (value.length() <= 10)
        {
            return value.substring(0, 1) + "***" + value.substring(value.length() - 1);
        }
        return value.substring(0, 6) + "****" + value.substring(value.length() - 4);
    }
}
