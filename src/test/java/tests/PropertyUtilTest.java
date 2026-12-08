package tests;

import exception.DatabaseException;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import util.PropertyUtil;

import java.nio.file.Files;
import java.nio.file.Path;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** The connection string is built from the settings file, never from hard-coded values. */
class PropertyUtilTest {

    @TempDir
    Path dir;

    @AfterEach
    void clear() {
        System.clearProperty(PropertyUtil.DB_CONFIG_PROPERTY);
    }

    @Test
    void connectionString_isBuiltFromTheSettingsFile() throws Exception {
        Path file = dir.resolve("db.properties");
        Files.writeString(file, """
                hostname=db.internal
                port=3307
                dbname=CyberSentinelDB
                username=sentinel
                password=p@ss&word
                params=rewriteBatchedStatements=true
                """);
        System.setProperty(PropertyUtil.DB_CONFIG_PROPERTY, file.toString());

        assertEquals("jdbc:mysql://db.internal:3307/CyberSentinelDB?user=sentinel&password=p%40ss%26word"
                + "&rewriteBatchedStatements=true", PropertyUtil.getPropertyString());
    }

    @Test
    void missingSetting_raisesDatabaseExceptionNamingTheKey() throws Exception {
        Path file = dir.resolve("db.properties");
        Files.writeString(file, "hostname=localhost\nport=3306\nusername=root\n");
        System.setProperty(PropertyUtil.DB_CONFIG_PROPERTY, file.toString());

        DatabaseException e = assertThrows(DatabaseException.class, PropertyUtil::getPropertyString);
        assertTrue(e.getMessage().contains("dbname"));
    }
}
