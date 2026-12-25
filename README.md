# TYMO Cloud 后端

TYMO 管理后台微服务，基于 Spring Boot 4.x / Spring Cloud & Alibaba / JDK 17，Java 包根为 `com.tymo`。

## 模块结构

| 模块 | 端口 | 说明 |
| --- | --- | --- |
| `tymo-gateway` | 8080 | 统一网关、验证码、路由与限流 |
| `tymo-auth` | 9200 | 认证授权中心 |
| `tymo-modules/tymo-system` | 9201 | 系统管理（用户、角色、菜单、字典、日志等） |
| `tymo-modules/tymo-file` | 9300 | 文件服务（头像上传、Excel 图片导入） |
| `tymo-modules/tymo-app` | 9204 | C 端 App 登录与账号模块（`/api/v1/auth/**`，与 B 端用户体系隔离） |
| `tymo-visual/tymo-monitor` | 9100 | 服务监控 |

公共模块位于 `tymo-api` 与 `tymo-common`，配置中心为 Nacos（`tymo-*-dev.yml`）。

## 本地基础设施

使用 Docker 启动 PostgreSQL 17 + pgvector（5432）、Redis（6379）、Nacos 3.3.1（8848，控制台 8081）：

```bash
cd docker
docker compose up -d tymo-postgres tymo-redis tymo-nacos
```

> 数据库（PostgreSQL 17 + pgvector，账号 `postgres/password`）：
> - `ry_cloud`：后台业务表 + App 表（`sql/ry_20261117.sql`、`sql/tymo_app_20261224.sql`，另需执行 `sql/tymo_app_patch_20261225.sql` 补 `app_privacy_policy` 与两处列）
> - `ry_config`：Nacos 配置库（`sql/nacos_pg-schema_3.3.1.sql`，配置内容备份 `sql/nacos_configs_tymo.json`）
> - `tymo_kb`：知识库向量库（已启用 `vector` 扩展，表待建）
>
> 旧 MySQL 脚本归档于 `sql/mysql-legacy/`。Nacos 3.3.1 鉴权已开启（admin 密码与 token 见本地 `.workbuddy/nacos_credentials.txt`，各服务 `bootstrap.yml` 已带本地凭据）；`docker/nacos/plugins/postgresql-42.7.12.jar` 为 PG JDBC 驱动挂载。

## 构建与启动

```bash
mvn -B -DskipTests clean package
```

依次启动 5 个 jar（需先确保 PostgreSQL、Redis、Nacos 就绪）：

```bash
java -jar tymo-gateway/target/tymo-gateway.jar
java -jar tymo-auth/target/tymo-auth.jar
java -jar tymo-modules/tymo-system/target/tymo-modules-system.jar
java -jar tymo-modules/tymo-file/target/tymo-modules-file.jar
java -jar tymo-visual/tymo-monitor/target/tymo-visual-monitor.jar
```

配套前端项目：`TYMO-Cloud-Vue3`。App 端接口设计与表结构见 `docs/TYMO_APP_接口文档.md`、`sql/tymo_app_20261224.sql`。
