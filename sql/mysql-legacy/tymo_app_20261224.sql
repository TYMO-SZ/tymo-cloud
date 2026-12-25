-- ----------------------------
-- TYMO APP 一期表结构（含账号登录体系与二期业务占位表）
-- 适用库：ry-cloud（与若依后台同库，便于管理后台聚合统计与统一备份）
-- 适用版本：MySQL 5.7+（当前 Docker mysql:5.7），utf8mb4 / InnoDB
-- 依据：TYMO_APP_PRD V1.0.xlsx + docs/TYMO_APP_接口文档.md
-- 说明：所有日期字段默认存储 UTC 时间；不预置任何虚构业务数据
-- ----------------------------

-- ----------------------------
-- 1、App 用户主表
-- ----------------------------
DROP TABLE IF EXISTS app_user;
CREATE TABLE app_user (
  user_id           BIGINT(20)    NOT NULL AUTO_INCREMENT    COMMENT 'App用户ID',
  user_no           VARCHAR(32)   NOT NULL                   COMMENT '用户编号（对外展示用，UUID无横杠）',
  email             VARCHAR(191)  DEFAULT NULL               COMMENT '邮箱登录标识（统一小写，唯一）',
  password          VARCHAR(100)  DEFAULT NULL               COMMENT 'BCrypt密码（Google/Apple-only用户为空）',
  nick_name         VARCHAR(64)   DEFAULT NULL               COMMENT '昵称',
  avatar_url        VARCHAR(500)  DEFAULT NULL               COMMENT '头像S3/CloudFront地址',
  gender            CHAR(1)       DEFAULT '0'                COMMENT '性别（0未知 1男 2女）',
  birth_year        SMALLINT(6)   DEFAULT NULL               COMMENT '出生年份（PRD画像初设）',
  locale            VARCHAR(16)   DEFAULT 'en-US'            COMMENT '语言（首发 en-US，测试 zh-CN）',
  register_source   VARCHAR(16)   NOT NULL DEFAULT 'EMAIL'   COMMENT '注册来源（EMAIL/GOOGLE/APPLE）',
  status            CHAR(1)       NOT NULL DEFAULT '0'       COMMENT '账号状态（0正常 1停用）',
  del_flag          CHAR(1)       NOT NULL DEFAULT '0'       COMMENT '删除标志（0存在 2删除）',
  privacy_version   VARCHAR(32)   DEFAULT NULL               COMMENT '最近同意的隐私政策版本',
  privacy_agreed_at DATETIME      DEFAULT NULL               COMMENT '最近同意隐私政策时间',
  deleted_at        DATETIME      DEFAULT NULL               COMMENT '账号注销时间',
  last_login_ip     VARCHAR(64)   DEFAULT NULL               COMMENT '最后登录IP',
  last_login_time   DATETIME      DEFAULT NULL               COMMENT '最后登录时间',
  create_by         VARCHAR(64)   DEFAULT ''                 COMMENT '创建者',
  create_time       DATETIME      NOT NULL DEFAULT CURRENT_TIMESTAMP COMMENT '创建时间',
  update_by         VARCHAR(64)   DEFAULT ''                 COMMENT '更新者',
  update_time       DATETIME      DEFAULT NULL               COMMENT '更新时间',
  remark            VARCHAR(500)  DEFAULT NULL               COMMENT '备注',
  PRIMARY KEY (user_id),
  UNIQUE KEY uk_app_user_no (user_no),
  UNIQUE KEY uk_app_user_email (email),
  KEY idx_app_user_register (register_source, create_time),
  KEY idx_app_user_status (status, del_flag)
) ENGINE=InnoDB AUTO_INCREMENT=1 DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci COMMENT='TYMO APP用户主表';

-- ----------------------------
-- 2、App 第三方登录绑定表
-- ----------------------------
DROP TABLE IF EXISTS app_user_oauth;
CREATE TABLE app_user_oauth (
  id                  BIGINT(20)   NOT NULL AUTO_INCREMENT   COMMENT '主键',
  user_id             BIGINT(20)   NOT NULL                  COMMENT 'App用户ID',
  provider            VARCHAR(16)  NOT NULL                  COMMENT '登录渠道（GOOGLE/APPLE/EMAIL）',
  provider_user_id    VARCHAR(191) NOT NULL                  COMMENT '第三方唯一标识（Google sub / Apple sub）',
  provider_email      VARCHAR(191) DEFAULT NULL              COMMENT '第三方返回邮箱（可能为Apple中继地址）',
  apple_refresh_token VARCHAR(500) DEFAULT NULL              COMMENT 'Apple刷新令牌（加密存储，用于账号注销revoke）',
  bind_time           DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP COMMENT '绑定时间',
  create_by           VARCHAR(64)  DEFAULT ''                COMMENT '创建者',
  create_time         DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP COMMENT '创建时间',
  update_by           VARCHAR(64)  DEFAULT ''                COMMENT '更新者',
  update_time         DATETIME     DEFAULT NULL              COMMENT '更新时间',
  remark              VARCHAR(500) DEFAULT NULL              COMMENT '备注',
  PRIMARY KEY (id),
  UNIQUE KEY uk_app_oauth_provider (provider, provider_user_id),
  KEY idx_app_oauth_user (user_id),
  KEY idx_app_oauth_email (provider_email)
) ENGINE=InnoDB AUTO_INCREMENT=1 DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci COMMENT='App第三方账号绑定表';

-- ----------------------------
-- 3、App 用户画像表（PRD F-002 初设定义，用户可修改）
-- ----------------------------
DROP TABLE IF EXISTS app_user_profile;
CREATE TABLE app_user_profile (
  user_id            BIGINT(20)   NOT NULL                  COMMENT 'App用户ID（主键，与app_user一对一）',
  hair_length        VARCHAR(32)  DEFAULT NULL              COMMENT '发长',
  hair_type          VARCHAR(64)  DEFAULT NULL              COMMENT '发质/发型（仅用户自述，不得过度声称识别）',
  face_shape         VARCHAR(32)  DEFAULT NULL              COMMENT '脸型',
  style_preference   VARCHAR(128) DEFAULT NULL              COMMENT '发型偏好',
  dressing_habit     VARCHAR(128) DEFAULT NULL              COMMENT '穿着习惯',
  safety_note        VARCHAR(500) DEFAULT NULL              COMMENT '温度/护理安全备注',
  extra_json         VARCHAR(2000) DEFAULT NULL             COMMENT '扩展画像JSON',
  create_by          VARCHAR(64)  DEFAULT ''                COMMENT '创建者',
  create_time        DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP COMMENT '创建时间',
  update_by          VARCHAR(64)  DEFAULT ''                COMMENT '更新者',
  update_time        DATETIME     DEFAULT NULL              COMMENT '更新时间',
  remark             VARCHAR(500) DEFAULT NULL              COMMENT '备注',
  PRIMARY KEY (user_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci COMMENT='App用户画像表';

-- ----------------------------
-- 4、App 登录审计表
-- ----------------------------
DROP TABLE IF EXISTS app_auth_log;
CREATE TABLE app_auth_log (
  id            BIGINT(20)   NOT NULL AUTO_INCREMENT       COMMENT '主键',
  user_id       BIGINT(20)   DEFAULT NULL                  COMMENT 'App用户ID（失败时可能为空）',
  login_type    VARCHAR(16)  NOT NULL                      COMMENT '动作/渠道（EMAIL/GOOGLE/APPLE/LOGOUT/REGISTER/DELETE）',
  identifier    VARCHAR(191) DEFAULT NULL                  COMMENT '登录标识（邮箱或第三方sub）',
  ipaddr        VARCHAR(64)  DEFAULT NULL                  COMMENT 'IP地址',
  device_os     VARCHAR(16)  DEFAULT NULL                  COMMENT '设备系统（IOS/ANDROID/WEB）',
  device_model  VARCHAR(128) DEFAULT NULL                  COMMENT '设备型号',
  app_version   VARCHAR(32)  DEFAULT NULL                  COMMENT 'App版本',
  status        CHAR(1)      NOT NULL DEFAULT '0'          COMMENT '结果（0成功 1失败）',
  fail_reason   VARCHAR(255) DEFAULT NULL                  COMMENT '失败原因',
  login_time    DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP COMMENT '发生时间',
  PRIMARY KEY (id),
  KEY idx_app_auth_user (user_id, login_time),
  KEY idx_app_auth_type (login_type, login_time),
  KEY idx_app_auth_identifier (identifier, login_time)
) ENGINE=InnoDB AUTO_INCREMENT=1 DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci COMMENT='App登录与注册审计表';

-- ----------------------------
-- 5、App 隐私同意记录表（PRD 隐私同意 / 撤回）
-- ----------------------------
DROP TABLE IF EXISTS app_consent_log;
CREATE TABLE app_consent_log (
  id              BIGINT(20)  NOT NULL AUTO_INCREMENT       COMMENT '主键',
  user_id         BIGINT(20)  NOT NULL                      COMMENT 'App用户ID',
  policy_version  VARCHAR(32) NOT NULL                      COMMENT '隐私政策版本',
  action          VARCHAR(16) NOT NULL                      COMMENT '动作（AGREE/WITHDRAW）',
  ipaddr          VARCHAR(64) DEFAULT NULL                  COMMENT '操作IP',
  create_time     DATETIME    NOT NULL DEFAULT CURRENT_TIMESTAMP COMMENT '操作时间',
  PRIMARY KEY (id),
  KEY idx_app_consent_user (user_id, create_time)
) ENGINE=InnoDB AUTO_INCREMENT=1 DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci COMMENT='App隐私政策同意记录表';

-- ----------------------------
-- 6、邮件发送审计表（验证码明文不落库）
-- ----------------------------
DROP TABLE IF EXISTS app_email_send_log;
CREATE TABLE app_email_send_log (
  id           BIGINT(20)   NOT NULL AUTO_INCREMENT       COMMENT '主键',
  email        VARCHAR(191) NOT NULL                      COMMENT '收件邮箱',
  scene        VARCHAR(32)  NOT NULL                      COMMENT '场景（REGISTER/LOGIN_BY_CODE/RESET_PASSWORD）',
  ipaddr       VARCHAR(64)  DEFAULT NULL                  COMMENT '请求IP',
  status       CHAR(1)      NOT NULL DEFAULT '0'          COMMENT '结果（0成功 1失败）',
  fail_reason  VARCHAR(255) DEFAULT NULL                  COMMENT '失败原因',
  send_time    DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP COMMENT '发送时间',
  PRIMARY KEY (id),
  KEY idx_app_email_log_email (email, send_time)
) ENGINE=InnoDB AUTO_INCREMENT=1 DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci COMMENT='App邮件发送审计表';

-- ----------------------------
-- 7、我的工具绑定表（PRD F-003）
-- ----------------------------
DROP TABLE IF EXISTS app_device;
CREATE TABLE app_device (
  id           BIGINT(20)   NOT NULL AUTO_INCREMENT       COMMENT '主键',
  user_id      BIGINT(20)   NOT NULL                      COMMENT 'App用户ID',
  sku          VARCHAR(64)  NOT NULL                      COMMENT '产品SKU（扫码映射）',
  model_code   VARCHAR(64)  DEFAULT NULL                  COMMENT '产品型号',
  serial_no    VARCHAR(64)  DEFAULT NULL                  COMMENT '设备序列号（可选）',
  bind_source  VARCHAR(16)  NOT NULL DEFAULT 'SCAN'       COMMENT '绑定方式（SCAN/MANUAL）',
  status       CHAR(1)      NOT NULL DEFAULT '0'          COMMENT '状态（0正常 1解绑）',
  bind_time    DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP COMMENT '绑定时间',
  create_by    VARCHAR(64)  DEFAULT ''                    COMMENT '创建者',
  create_time  DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP COMMENT '创建时间',
  update_by    VARCHAR(64)  DEFAULT ''                    COMMENT '更新者',
  update_time  DATETIME     DEFAULT NULL                  COMMENT '更新时间',
  remark       VARCHAR(500) DEFAULT NULL                  COMMENT '备注',
  PRIMARY KEY (id),
  KEY idx_app_device_user (user_id, status),
  KEY idx_app_device_sku (sku)
) ENGINE=InnoDB AUTO_INCREMENT=1 DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci COMMENT='App我的工具绑定表';

-- ----------------------------
-- 8、产品SKU字典表（PRD F-003/004/005/006/016）
-- ----------------------------
DROP TABLE IF EXISTS app_product_sku;
CREATE TABLE app_product_sku (
  id              BIGINT(20)   NOT NULL AUTO_INCREMENT     COMMENT '主键',
  sku             VARCHAR(64)  NOT NULL                    COMMENT '产品SKU',
  model_code      VARCHAR(64)  NOT NULL                    COMMENT '型号（如HC506P）',
  product_name    VARCHAR(128) NOT NULL                    COMMENT '产品名称',
  product_image   VARCHAR(500) DEFAULT NULL                COMMENT '真实产品图URL',
  barcode         VARCHAR(64)  DEFAULT NULL                COMMENT '扫码条码',
  category        VARCHAR(64)  DEFAULT NULL                COMMENT '品类',
  param_rules_json VARCHAR(2000) DEFAULT NULL              COMMENT '档位/温度参数与安全边界JSON',
  status          CHAR(1)      NOT NULL DEFAULT '0'        COMMENT '状态（0上架 1停用/停产）',
  create_time     DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP COMMENT '创建时间',
  update_time     DATETIME     DEFAULT NULL                COMMENT '更新时间',
  remark          VARCHAR(500) DEFAULT NULL                COMMENT '备注',
  PRIMARY KEY (id),
  UNIQUE KEY uk_app_sku (sku),
  KEY idx_app_sku_barcode (barcode),
  KEY idx_app_sku_model (model_code)
) ENGINE=InnoDB AUTO_INCREMENT=1 DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci COMMENT='App产品SKU字典表';

-- ----------------------------
-- 9、用户照片表（PRD F-001/F-020，文件本体存S3）
-- ----------------------------
DROP TABLE IF EXISTS app_photo;
CREATE TABLE app_photo (
  id              BIGINT(20)   NOT NULL AUTO_INCREMENT     COMMENT '主键',
  user_id         BIGINT(20)   NOT NULL                    COMMENT 'App用户ID',
  purpose         VARCHAR(32)  NOT NULL DEFAULT 'STYLE_ANALYSIS' COMMENT '用途（STYLE_ANALYSIS/AVATAR/FEEDBACK）',
  s3_key          VARCHAR(500) NOT NULL                    COMMENT 'S3对象Key',
  cdn_url         VARCHAR(500) DEFAULT NULL                COMMENT 'CloudFront访问地址',
  file_name       VARCHAR(255) DEFAULT NULL                COMMENT '原始文件名',
  content_type    VARCHAR(64)  DEFAULT NULL                COMMENT 'MIME类型',
  file_size       BIGINT(20)   DEFAULT NULL                COMMENT '字节数',
  width           INT(11)      DEFAULT NULL                COMMENT '宽',
  height          INT(11)      DEFAULT NULL                COMMENT '高',
  status          VARCHAR(24)  NOT NULL DEFAULT 'ACTIVE'   COMMENT '状态（ACTIVE/PENDING_DELETE/DELETED）',
  retention_until DATETIME     DEFAULT NULL                COMMENT '留存截止日（PRD F-020待定）',
  create_time     DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP COMMENT '创建时间',
  delete_time     DATETIME     DEFAULT NULL                COMMENT '删除时间',
  remark          VARCHAR(500) DEFAULT NULL                COMMENT '备注',
  PRIMARY KEY (id),
  KEY idx_app_photo_user (user_id, create_time),
  KEY idx_app_photo_status (status, retention_until)
) ENGINE=InnoDB AUTO_INCREMENT=1 DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci COMMENT='App用户照片元数据表';

-- ----------------------------
-- 10、AI 会话表（PRD F-002 造型分析 / F-008 问答）
-- ----------------------------
DROP TABLE IF EXISTS app_ai_session;
CREATE TABLE app_ai_session (
  id            BIGINT(20)   NOT NULL AUTO_INCREMENT       COMMENT '主键',
  user_id       BIGINT(20)   NOT NULL                      COMMENT 'App用户ID',
  session_type  VARCHAR(16)  NOT NULL                      COMMENT '会话类型（STYLE/QA）',
  title         VARCHAR(255) DEFAULT NULL                  COMMENT '会话标题',
  status        VARCHAR(16)  NOT NULL DEFAULT 'ACTIVE'     COMMENT '状态（ACTIVE/CLOSED）',
  context_json  VARCHAR(2000) DEFAULT NULL                 COMMENT '会话上下文摘要JSON',
  create_time   DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP COMMENT '创建时间',
  update_time   DATETIME     DEFAULT NULL                  COMMENT '更新时间',
  PRIMARY KEY (id),
  KEY idx_app_ai_session_user (user_id, session_type, create_time)
) ENGINE=InnoDB AUTO_INCREMENT=1 DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci COMMENT='App AI会话表';

-- ----------------------------
-- 11、AI 消息表
-- ----------------------------
DROP TABLE IF EXISTS app_ai_message;
CREATE TABLE app_ai_message (
  id            BIGINT(20)   NOT NULL AUTO_INCREMENT       COMMENT '主键',
  session_id    BIGINT(20)   NOT NULL                      COMMENT '会话ID',
  user_id       BIGINT(20)   NOT NULL                      COMMENT 'App用户ID',
  role          VARCHAR(16)  NOT NULL                      COMMENT '角色（USER/ASSISTANT/SYSTEM）',
  content       TEXT         DEFAULT NULL                  COMMENT '消息文本',
  photo_id      BIGINT(20)   DEFAULT NULL                  COMMENT '关联照片ID',
  model         VARCHAR(64)  DEFAULT NULL                  COMMENT '调用模型名称',
  prompt_tokens INT(11)      DEFAULT NULL                  COMMENT '输入token',
  completion_tokens INT(11)  DEFAULT NULL                  COMMENT '输出token',
  latency_ms    INT(11)      DEFAULT NULL                  COMMENT '耗时毫秒',
  status        VARCHAR(16)  NOT NULL DEFAULT 'SUCCESS'    COMMENT '状态（SUCCESS/FAILED）',
  create_time   DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP COMMENT '创建时间',
  PRIMARY KEY (id),
  KEY idx_app_ai_msg_session (session_id, create_time),
  KEY idx_app_ai_msg_user (user_id, create_time)
) ENGINE=InnoDB AUTO_INCREMENT=1 DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci COMMENT='App AI消息表';

-- ----------------------------
-- 12、教程表（PRD F-004/F-010）
-- ----------------------------
DROP TABLE IF EXISTS app_tutorial;
CREATE TABLE app_tutorial (
  id             BIGINT(20)   NOT NULL AUTO_INCREMENT      COMMENT '主键',
  sku            VARCHAR(64)  DEFAULT NULL                 COMMENT '关联SKU（严格对应真实型号）',
  title          VARCHAR(255) NOT NULL                     COMMENT '教程标题',
  cover_url      VARCHAR(500) DEFAULT NULL                 COMMENT '封面图',
  media_url      VARCHAR(500) DEFAULT NULL                 COMMENT '图文/视频地址',
  media_type     VARCHAR(16)  NOT NULL DEFAULT 'VIDEO'     COMMENT '类型（VIDEO/ARTICLE）',
  category       VARCHAR(64)  DEFAULT NULL                 COMMENT '分类',
  duration_sec   INT(11)      DEFAULT NULL                 COMMENT '时长秒',
  license_scope  VARCHAR(255) DEFAULT NULL                 COMMENT '授权范围（PRD F-017）',
  license_expire DATETIME     DEFAULT NULL                 COMMENT '授权到期自动下架时间',
  status         CHAR(1)      NOT NULL DEFAULT '0'         COMMENT '状态（0上架 1下架）',
  sort           INT(11)      DEFAULT 0                    COMMENT '排序',
  create_time    DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP COMMENT '创建时间',
  update_time    DATETIME     DEFAULT NULL                 COMMENT '更新时间',
  remark         VARCHAR(500) DEFAULT NULL                 COMMENT '备注',
  PRIMARY KEY (id),
  KEY idx_app_tutorial_sku (sku, status),
  KEY idx_app_tutorial_status (status, sort)
) ENGINE=InnoDB AUTO_INCREMENT=1 DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci COMMENT='App产品教程表';

-- ----------------------------
-- 13、热门视频内容表（PRD F-007/F-013~017，不存虚构播放量）
-- ----------------------------
DROP TABLE IF EXISTS app_content_video;
CREATE TABLE app_content_video (
  id              BIGINT(20)   NOT NULL AUTO_INCREMENT     COMMENT '主键',
  title           VARCHAR(255) NOT NULL                    COMMENT '标题',
  cover_url       VARCHAR(500) NOT NULL                    COMMENT '双列卡片封面',
  video_url       VARCHAR(500) DEFAULT NULL                COMMENT '视频地址或来源链接',
  category        VARCHAR(64)  DEFAULT NULL                COMMENT '分类（吹风造型/自动卷发/蓬松热梳/顺滑直发）',
  tags_json       VARCHAR(1000) DEFAULT NULL               COMMENT '标签JSON',
  sku             VARCHAR(64)  DEFAULT NULL                COMMENT '对应真实型号（不明则置空，不得硬标）',
  author_name     VARCHAR(128) DEFAULT NULL                COMMENT '达人来源',
  license_scope   VARCHAR(500) DEFAULT NULL                COMMENT '授权范围（PRD F-017）',
  license_expire  DATETIME     DEFAULT NULL                COMMENT '授权到期自动下架',
  status          CHAR(1)      NOT NULL DEFAULT '0'        COMMENT '状态（0上架 1下架）',
  sort            INT(11)      DEFAULT 0                   COMMENT '排序',
  create_time     DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP COMMENT '创建时间',
  update_time     DATETIME     DEFAULT NULL                COMMENT '更新时间',
  remark          VARCHAR(500) DEFAULT NULL                COMMENT '备注',
  PRIMARY KEY (id),
  KEY idx_app_video_category (category, status, sort),
  KEY idx_app_video_license (license_expire, status)
) ENGINE=InnoDB AUTO_INCREMENT=1 DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci COMMENT='App热门视频内容表';

-- ----------------------------
-- 14、FAQ 表（PRD F-006/F-009）
-- ----------------------------
DROP TABLE IF EXISTS app_faq;
CREATE TABLE app_faq (
  id          BIGINT(20)   NOT NULL AUTO_INCREMENT         COMMENT '主键',
  sku         VARCHAR(64)  DEFAULT NULL                    COMMENT '关联SKU（为空表示通用FAQ）',
  question    VARCHAR(500) NOT NULL                        COMMENT '问题',
  answer      TEXT         NOT NULL                        COMMENT '答案',
  quick_tag   VARCHAR(64)  DEFAULT NULL                    COMMENT '快捷问题标签（F-009）',
  status      CHAR(1)      NOT NULL DEFAULT '0'            COMMENT '状态（0启用 1停用）',
  sort        INT(11)      DEFAULT 0                       COMMENT '排序',
  create_time DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP COMMENT '创建时间',
  update_time DATETIME     DEFAULT NULL                    COMMENT '更新时间',
  PRIMARY KEY (id),
  KEY idx_app_faq_sku (sku, status, sort)
) ENGINE=InnoDB AUTO_INCREMENT=1 DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci COMMENT='App常见问题表';

-- ----------------------------
-- 15、真实用户评价表（PRD F-011/F-012）
-- ----------------------------
DROP TABLE IF EXISTS app_review;
CREATE TABLE app_review (
  id            BIGINT(20)   NOT NULL AUTO_INCREMENT       COMMENT '主键',
  user_id       BIGINT(20)   NOT NULL                      COMMENT 'App用户ID',
  sku           VARCHAR(64)  DEFAULT NULL                  COMMENT '关联SKU',
  device_id     BIGINT(20)   DEFAULT NULL                  COMMENT '关联已绑定设备ID',
  rating        TINYINT(4)   NOT NULL                      COMMENT '评分1-5',
  content       VARCHAR(2000) DEFAULT NULL                 COMMENT '评价内容',
  img_urls_json VARCHAR(2000) DEFAULT NULL                 COMMENT '授权图片地址JSON',
  nick_masked   VARCHAR(64)  DEFAULT NULL                  COMMENT '脱敏展示昵称',
  audit_status  VARCHAR(16)  NOT NULL DEFAULT 'PENDING'    COMMENT '审核状态（PENDING/APPROVED/REJECTED/OFFLINE）',
  create_time   DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP COMMENT '创建时间',
  update_time   DATETIME     DEFAULT NULL                  COMMENT '更新时间',
  PRIMARY KEY (id),
  KEY idx_app_review_sku (sku, audit_status, create_time),
  KEY idx_app_review_user (user_id)
) ENGINE=InnoDB AUTO_INCREMENT=1 DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci COMMENT='App用户评价表';

-- ----------------------------
-- 16、问题反馈表（PRD 沟通记录第6点）
-- ----------------------------
DROP TABLE IF EXISTS app_feedback;
CREATE TABLE app_feedback (
  id            BIGINT(20)   NOT NULL AUTO_INCREMENT       COMMENT '主键',
  user_id       BIGINT(20)   DEFAULT NULL                  COMMENT 'App用户ID（允许匿名反馈则为空）',
  feedback_type VARCHAR(32)  NOT NULL DEFAULT 'GENERAL'    COMMENT '类型（PRODUCT/TOOL/ACCOUNT/GENERAL）',
  content       VARCHAR(2000) NOT NULL                     COMMENT '反馈内容',
  contact       VARCHAR(191) DEFAULT NULL                  COMMENT '联系方式（可选）',
  app_version   VARCHAR(32)  DEFAULT NULL                  COMMENT 'App版本',
  device_model  VARCHAR(128) DEFAULT NULL                  COMMENT '设备型号',
  status        VARCHAR(16)  NOT NULL DEFAULT 'OPEN'       COMMENT '处理状态（OPEN/PROCESSING/CLOSED）',
  handle_remark VARCHAR(500) DEFAULT NULL                  COMMENT '处理备注',
  create_time   DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP COMMENT '创建时间',
  update_time   DATETIME     DEFAULT NULL                  COMMENT '更新时间',
  PRIMARY KEY (id),
  KEY idx_app_feedback_user (user_id, create_time),
  KEY idx_app_feedback_status (status, create_time)
) ENGINE=InnoDB AUTO_INCREMENT=1 DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci COMMENT='App问题反馈表';
