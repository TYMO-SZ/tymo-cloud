package com.tymo.app.mapper;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import java.io.InputStream;
import java.lang.reflect.Field;
import java.lang.reflect.Modifier;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.ResultSet;
import java.sql.Statement;
import java.time.LocalDateTime;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.stream.Collectors;
import org.apache.ibatis.builder.xml.XMLMapperBuilder;
import org.apache.ibatis.datasource.unpooled.UnpooledDataSource;
import org.apache.ibatis.mapping.Environment;
import org.apache.ibatis.session.Configuration;
import org.apache.ibatis.session.SqlSession;
import org.apache.ibatis.session.SqlSessionFactory;
import org.apache.ibatis.session.SqlSessionFactoryBuilder;
import org.apache.ibatis.transaction.jdbc.JdbcTransactionFactory;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import com.tymo.app.domain.entity.AppUser;
import com.tymo.app.domain.entity.AppUserOauth;

/**
 * T03 冒烟验证：实体字段与 ry_cloud 表结构一一对应 + MyBatis XML CRUD 全链路。
 * 通过环境变量注入本地测试库凭据，未配置时跳过，避免凭据入库。
 */
class AppUserMapperTest
{
    private static final String DB_URL = System.getenv().getOrDefault(
            "AUTH_TEST_DB_URL", "jdbc:postgresql://localhost:5432/ry_cloud");
    private static final String DB_USER = System.getenv("AUTH_TEST_DB_USER");
    private static final String DB_PASSWORD = System.getenv("AUTH_TEST_DB_PASSWORD");

    private static SqlSessionFactory sqlSessionFactory;

    @BeforeAll
    static void initFactory()
    {
        assumeTrue(DB_USER != null && DB_PASSWORD != null,
                "设置 AUTH_TEST_DB_USER / AUTH_TEST_DB_PASSWORD 后执行数据库冒烟测试");
        UnpooledDataSource dataSource = new UnpooledDataSource("org.postgresql.Driver", DB_URL, DB_USER, DB_PASSWORD);
        Environment env = new Environment("test", new JdbcTransactionFactory(), dataSource);
        Configuration configuration = new Configuration(env);
        loadMapper(configuration, "mapper/app/AppUserMapper.xml");
        loadMapper(configuration, "mapper/app/AppUserOauthMapper.xml");
        sqlSessionFactory = new SqlSessionFactoryBuilder().build(configuration);
    }

    private static void loadMapper(Configuration configuration, String resource)
    {
        try (InputStream in = AppUserMapperTest.class.getClassLoader().getResourceAsStream(resource))
        {
            assertNotNull(in, "Mapper XML 不存在: " + resource);
            new XMLMapperBuilder(in, configuration, resource, configuration.getSqlFragments()).parse();
        }
        catch (Exception e)
        {
            throw new IllegalStateException("加载 Mapper XML 失败: " + resource, e);
        }
    }

    private static String toSnakeCase(String camelCase)
    {
        return camelCase.replaceAll("([A-Z])", "_$1").toLowerCase(Locale.ROOT);
    }

    private static Set<String> loadColumns(Connection connection, String table) throws Exception
    {
        Set<String> columns = new HashSet<>();
        try (Statement st = connection.createStatement();
             ResultSet rs = st.executeQuery("SELECT column_name FROM information_schema.columns "
                     + "WHERE table_schema = 'public' AND table_name = '" + table + "'"))
        {
            while (rs.next())
            {
                columns.add(rs.getString(1));
            }
        }
        return columns;
    }

    private static Set<String> entityColumns(Class<?> entityClass)
    {
        return Arrays.stream(entityClass.getDeclaredFields())
                .filter(f -> !f.isSynthetic() && !Modifier.isStatic(f.getModifiers()))
                .map(Field::getName)
                .map(AppUserMapperTest::toSnakeCase)
                .collect(Collectors.toSet());
    }

    @Test
    void entityFieldsMatchDatabaseColumns() throws Exception
    {
        try (Connection conn = DriverManager.getConnection(DB_URL, DB_USER, DB_PASSWORD))
        {
            assertEquals(loadColumns(conn, "app_user"), entityColumns(AppUser.class),
                    "AppUser 字段与 app_user 表列必须一一对应");
            assertEquals(loadColumns(conn, "app_user_oauth"), entityColumns(AppUserOauth.class),
                    "AppUserOauth 字段与 app_user_oauth 表列必须一一对应");
        }
    }

    @Test
    void mapperCrudSmoke() throws Exception
    {
        String suffix = String.valueOf(System.nanoTime());
        String email = "t03-smoke-" + suffix + "@example.com";
        String providerEmail = "Apple.Id." + suffix + "@privaterelay.appleid.com";

        try (Connection conn = DriverManager.getConnection(DB_URL, DB_USER, DB_PASSWORD);
             SqlSession session = sqlSessionFactory.openSession(conn))
        {
            conn.setAutoCommit(false);
            try
            {
                AppUserMapper userMapper = session.getMapper(AppUserMapper.class);
                AppUserOauthMapper oauthMapper = session.getMapper(AppUserOauthMapper.class);
                LocalDateTime now = LocalDateTime.now();

                AppUser user = new AppUser();
                user.setUserNo("U" + suffix);
                user.setEmail(email);
                user.setPassword("$2a$10$smoke-only-hash");
                user.setRegisterSource("EMAIL");
                user.setCreateBy("T03");
                assertEquals(1, userMapper.insert(user));
                assertNotNull(user.getUserId(), "insert 应回填 user_id");

                // 大小写混用 + 首尾空格，验证 selectByEmail 规范化小写
                AppUser found = userMapper.selectByEmail("  " + email.toUpperCase(Locale.ROOT) + " ");
                assertNotNull(found);
                assertEquals(user.getUserId(), found.getUserId());
                assertEquals(email, found.getEmail());
                assertNotNull(found.getCreateTime());

                assertEquals(1, userMapper.updateLastLogin(user.getUserId(), "127.0.0.1", now));
                assertEquals(1, userMapper.updatePassword(user.getUserId(), "$2a$10$new-hash", now, "T03"));
                AppUser updated = userMapper.selectByUserId(user.getUserId());
                assertEquals("127.0.0.1", updated.getLastLoginIp());
                assertEquals("$2a$10$new-hash", updated.getPassword());
                assertNotNull(updated.getPasswordSetAt());

                AppUserOauth oauth = new AppUserOauth();
                oauth.setUserId(user.getUserId());
                oauth.setProvider("APPLE");
                oauth.setProviderUserId("apple-sub-" + suffix);
                oauth.setProviderEmail(providerEmail);
                oauth.setAppleRefreshToken("enc:ciphertext");
                oauth.setCreateBy("T03");
                assertEquals(1, oauthMapper.insert(oauth));
                assertNotNull(oauth.getId(), "insert 应回填主键 id");

                AppUserOauth bySub = oauthMapper.selectByProviderAndSub("APPLE", oauth.getProviderUserId());
                assertNotNull(bySub);
                assertEquals(user.getUserId(), bySub.getUserId());
                assertEquals("enc:ciphertext", bySub.getAppleRefreshToken());

                List<AppUserOauth> byEmail = oauthMapper.selectByProviderEmail(providerEmail.toLowerCase(Locale.ROOT));
                assertEquals(1, byEmail.size());
                assertEquals(oauth.getId(), byEmail.get(0).getId());

                assertEquals(1, oauthMapper.updateAppleRefreshToken(oauth.getId(), null, "T03", now));
                assertNull(oauthMapper.selectById(oauth.getId()).getAppleRefreshToken());
                assertTrue(oauthMapper.selectByProviderEmail("nobody@example.com").isEmpty());
            }
            finally
            {
                conn.rollback();
            }
        }
    }
}
