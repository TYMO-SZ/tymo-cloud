-- 后台新增「会员管理」顶级页签及按钮权限（PostgreSQL，幂等可执行）
-- 依赖：app_user / app_user_oauth 表（sql/tymo_app_20261224.sql）
-- 路由：/member → component system/member/index → API /system/member/**
-- 说明：tymo-system 的 @RequiresPermissions 使用 system:member:* 权限标识

INSERT INTO sys_menu (
    menu_id, menu_name, parent_id, order_num, path, component, query, route_name,
    is_frame, is_cache, menu_type, visible, status, perms, icon,
    create_by, create_time, remark
) VALUES (
    5, '会员管理', 0, 4, 'member', 'system/member/index', NULL, 'Member',
    1, 0, 'C', '0', '0', 'system:member:list', 'peoples',
    'admin', now(), 'C端App会员管理页签'
) ON CONFLICT (menu_id) DO NOTHING;

INSERT INTO sys_menu (
    menu_id, menu_name, parent_id, order_num, path, component, query, route_name,
    is_frame, is_cache, menu_type, visible, status, perms, icon,
    create_by, create_time, remark
) VALUES (
    2000, '会员查询', 5, 1, '#', NULL, NULL, '',
    1, 0, 'F', '0', '0', 'system:member:query', '#',
    'admin', now(), '查看会员详情与第三方绑定'
) ON CONFLICT (menu_id) DO NOTHING;

INSERT INTO sys_menu (
    menu_id, menu_name, parent_id, order_num, path, component, query, route_name,
    is_frame, is_cache, menu_type, visible, status, perms, icon,
    create_by, create_time, remark
) VALUES (
    2001, '会员状态修改', 5, 2, '#', NULL, NULL, '',
    1, 0, 'F', '0', '0', 'system:member:edit', '#',
    'admin', now(), '启用或停用C端会员'
) ON CONFLICT (menu_id) DO NOTHING;

-- 授权给超级管理员与普通角色（超级管理员本身还会绕过菜单过滤）
INSERT INTO sys_role_menu (role_id, menu_id) VALUES (1, 5), (1, 2000), (1, 2001)
ON CONFLICT (role_id, menu_id) DO NOTHING;

INSERT INTO sys_role_menu (role_id, menu_id) VALUES (2, 5), (2, 2000), (2, 2001)
ON CONFLICT (role_id, menu_id) DO NOTHING;
