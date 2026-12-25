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
import com.tymo.app.domain.AuthErrorCode;
import com.tymo.app.domain.ConsentAction;
import com.tymo.app.domain.LoginType;
import com.tymo.app.domain.entity.AppAuthLog;
import com.tymo.app.domain.entity.AppConsentLog;
import com.tymo.app.support.AuditRecorder;
import com.tymo.app.support.DeviceInfo;

/**
 * T04 冒烟验证：审计/同意实体字段与表列对应 + MyBatis XML 写入与查询。
 * 通过环境变量注入本地测试库凭据，未配置时跳过，避免凭据入库。
 */
class AppAuthLogMapperTest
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
        loadMapper(configuration, "mapper/app/AppAuthLogMapper.xml");
        loadMapper(configuration, "mapper/app/AppConsentLogMapper.xml");
        sqlSessionFactory = new SqlSessionFactoryBuilder().build(configuration);
    }

    private static void loadMapper(Configuration configuration, String resource)
    {
        try (InputStream in = AppAuthLogMapperTest.class.getClassLoader().getResourceAsStream(resource))
        {
            assertNotNull(in, "Mapper XML 不存在: " + resource);
            new XMLMapperBuilder(in, configuration, resource, configuration.getSqlFragments()).parse();
        }
        catch (Exception e)
        {
            throw new IllegalStateException("加载 Mapper XML 失败: " + resource, e);
        }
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
                .map(name -> name.replaceAll("([A-Z])", "_$1").toLowerCase(Locale.ROOT))
                .collect(Collectors.toSet());
    }

    @Test
    void entityFieldsMatchDatabaseColumns() throws Exception
    {
        try (Connection conn = DriverManager.getConnection(DB_URL, DB_USER, DB_PASSWORD))
        {
            assertEquals(loadColumns(conn, "app_auth_log"), entityColumns(AppAuthLog.class));
            assertEquals(loadColumns(conn, "app_consent_log"), entityColumns(AppConsentLog.class));
        }
    }

    @Test
    void auditAndConsentMapperSmoke() throws Exception
    {
        String email = "t04-smoke-" + System.nanoTime() + "@example.com";
        DeviceInfo device = new DeviceInfo("IOS", "iPhone16,2", "1.2.3", "203.0.113.9");

        try (Connection conn = DriverManager.getConnection(DB_URL, DB_USER, DB_PASSWORD);
             SqlSession session = sqlSessionFactory.openSession(conn))
        {
            conn.setAutoCommit(false);
            try
            {
                AppAuthLogMapper authLogMapper = session.getMapper(AppAuthLogMapper.class);
                AppConsentLogMapper consentLogMapper = session.getMapper(AppConsentLogMapper.class);
                AuditRecorder recorder = new AuditRecorder(authLogMapper, consentLogMapper);

                recorder.record(LoginType.EMAIL, null, email, device, false, AuthErrorCode.AUTH_1001);
                recorder.record(LoginType.EMAIL, 999999L, email, device, true, null);
                recorder.recordConsent(999999L, "2026.12.1", ConsentAction.AGREE, device);
                recorder.recordConsent(999999L, "2026.12.1", ConsentAction.WITHDRAW, null);

                List<AppAuthLog> byIdentifier = authLogMapper.selectByIdentifier(email.toUpperCase(Locale.ROOT), 10);
                assertEquals(2, byIdentifier.size());
                assertNotNull(byIdentifier.get(0).getId());
                assertNotNull(byIdentifier.get(0).getLoginTime());
                Set<String> statuses = byIdentifier.stream().map(AppAuthLog::getStatus).collect(Collectors.toSet());
                assertTrue(statuses.contains("0"));
                assertTrue(statuses.contains("1"));
                assertTrue(byIdentifier.stream().anyMatch(l -> "AUTH-1001".equals(l.getFailReason())));

                // 失败审计 userId 为空，按 999999 只应查到成功那 1 条
                assertEquals(1, authLogMapper.selectByUserId(999999L, 10).size());

                List<AppConsentLog> consents = consentLogMapper.selectByUserId(999999L, 10);
                assertEquals(2, consents.size());
                assertNotNull(consents.get(0).getId());
                assertNotNull(consents.get(0).getCreateTime());
                AppConsentLog latestAgree = consentLogMapper.selectLatestByUserAndAction(999999L, "AGREE");
                assertNotNull(latestAgree);
                assertEquals("2026.12.1", latestAgree.getPolicyVersion());
                assertEquals("203.0.113.9", latestAgree.getIpaddr());
                assertNull(consentLogMapper.selectLatestByUserAndAction(999999L, "UNKNOWN"));
            }
            finally
            {
                conn.rollback();
            }
        }
    }
}
