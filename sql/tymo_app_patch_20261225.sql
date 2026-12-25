-- tymo_app 登录模块上线补齐脚本（2026-12-25）
-- 适用：全新部署从 sql/tymo_app_20261224.sql 建表后，执行本文件补齐隐私政策表与两处列差异；
--      已有环境重复执行安全（全部 IF NOT EXISTS / 条件插入）。
-- 执行库：ry_cloud（PostgreSQL 17）

-- ----------------------------------------------------------------------------
-- 1. App 隐私政策版本表（登录/同意门禁 /consent 依赖，缺失则隐私同意返回 AUTH-1003）
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS app_privacy_policy (
    version        varchar(32)  NOT NULL,
    effective_time timestamp    NOT NULL,
    policy_url     varchar(500) NOT NULL,
    is_current     char(1)      NOT NULL DEFAULT '0',
    create_by      varchar(64)  NOT NULL DEFAULT '',
    create_time    timestamp    NOT NULL DEFAULT CURRENT_TIMESTAMP,
    update_by      varchar(64)  NOT NULL DEFAULT '',
    update_time    timestamp,
    remark         varchar(500),
    CONSTRAINT pk_app_privacy_policy PRIMARY KEY (version)
);

CREATE UNIQUE INDEX IF NOT EXISTS uk_app_privacy_policy_current ON app_privacy_policy (is_current) WHERE is_current = '1';

COMMENT ON TABLE  app_privacy_policy IS 'App隐私政策版本表';
COMMENT ON COLUMN app_privacy_policy.version IS '政策版本号，如 2026.12.1';
COMMENT ON COLUMN app_privacy_policy.effective_time IS '生效时间';
COMMENT ON COLUMN app_privacy_policy.policy_url IS '政策页面地址';
COMMENT ON COLUMN app_privacy_policy.is_current IS '是否当前生效版本（0否 1是，仅允许一条为1）';

-- 首发版本（版本号 / 生效时间 / 政策地址可按法务最终稿调整；如需换版：先将旧行 is_current 置 '0' 再插入新行）
INSERT INTO app_privacy_policy (version, effective_time, policy_url, is_current, create_by, create_time, update_by, remark)
SELECT '2026.12.1', TIMESTAMP '2026-12-24 00:00:00', 'https://tymo.example.com/privacy/2026.12.1', '1', 'system', CURRENT_TIMESTAMP, 'system', '首发版本（占位，上线前替换为正式隐私政策地址）'
WHERE NOT EXISTS (SELECT 1 FROM app_privacy_policy WHERE is_current = '1');

-- ----------------------------------------------------------------------------
-- 2. app_user 新增 password_set_at（记录密码设置时间；验证码登录自动注册账号该列为空）
-- ----------------------------------------------------------------------------
ALTER TABLE app_user ADD COLUMN IF NOT EXISTS password_set_at timestamp;
COMMENT ON COLUMN app_user.password_set_at IS '密码设置/最近修改时间（无密码账号为空）';

-- ----------------------------------------------------------------------------
-- 3. app_email_send_log 新增 request_id 与按邮箱+场景+时间的查询索引
-- ----------------------------------------------------------------------------
ALTER TABLE app_email_send_log ADD COLUMN IF NOT EXISTS request_id varchar(64);
COMMENT ON COLUMN app_email_send_log.request_id IS '发信请求ID（与验证码邮件模板/日志关联）';

CREATE INDEX IF NOT EXISTS idx_email_scene_time ON app_email_send_log (email, scene, send_time);
