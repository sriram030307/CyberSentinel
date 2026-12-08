package util;

import exception.DatabaseException;

import java.io.IOException;
import java.io.InputStream;
import java.io.Reader;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Properties;

/**
 * Reads the settings files. Credentials live only in db.properties - never in source code.
 *
 * <p>Lookup order for a file: (1) the path in the system property {@value #DB_CONFIG_PROPERTY} (db file only),
 * (2) a file of that name in the working directory, (3) the classpath (src/main/resources).</p>
 */
public final class PropertyUtil {

    public static final String DB_CONFIG_PROPERTY = "cybersentinel.db.config";
    public static final String DB_FILE = "db.properties";
    public static final String APP_FILE = "app.properties";

    private PropertyUtil() {
    }

    /** Builds the JDBC connection string from hostname, dbname, username, password and port. */
    public static String getPropertyString() {
        String override = System.getProperty(DB_CONFIG_PROPERTY);
        Properties p = override != null ? loadFile(Path.of(override)) : load(DB_FILE);
        return buildConnectionString(p);
    }

    static String buildConnectionString(Properties p) {
        String host = required(p, "hostname");
        String port = required(p, "port");
        String db = required(p, "dbname");
        String user = required(p, "username");
        String password = p.getProperty("password", "");
        String params = p.getProperty("params", "").trim();
        StringBuilder url = new StringBuilder("jdbc:mysql://")
                .append(host).append(':').append(port).append('/').append(db)
                .append("?user=").append(encode(user))
                .append("&password=").append(encode(password));
        if (!params.isEmpty()) {
            url.append('&').append(params);
        }
        return url.toString();
    }

    /** Loads a settings file by name (working directory first, then classpath). */
    public static Properties load(String fileName) {
        Path local = Path.of(fileName);
        if (Files.isRegularFile(local)) {
            return loadFile(local);
        }
        try (InputStream in = PropertyUtil.class.getClassLoader().getResourceAsStream(fileName)) {
            if (in == null) {
                throw new DatabaseException("Settings file '" + fileName + "' not found in the working directory or on the classpath",
                        null);
            }
            Properties p = new Properties();
            p.load(in);
            return p;
        } catch (IOException e) {
            throw new DatabaseException("Could not read settings file '" + fileName + "'", e);
        }
    }

    /** Same as {@link #load} but returns empty properties when the file does not exist. */
    public static Properties loadOptional(String fileName) {
        try {
            return load(fileName);
        } catch (DatabaseException e) {
            return new Properties();
        }
    }

    private static Properties loadFile(Path path) {
        try (Reader r = Files.newBufferedReader(path, StandardCharsets.UTF_8)) {
            Properties p = new Properties();
            p.load(r);
            return p;
        } catch (IOException e) {
            throw new DatabaseException("Could not read settings file '" + path + "'", e);
        }
    }

    private static String required(Properties p, String key) {
        String v = p.getProperty(key);
        if (v == null || v.isBlank()) {
            throw new DatabaseException("Setting '" + key + "' is missing from " + DB_FILE, null);
        }
        return v.trim();
    }

    private static String encode(String s) {
        return URLEncoder.encode(s, StandardCharsets.UTF_8);
    }
}
