package util;

import exception.DatabaseException;

import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.SQLException;

/**
 * Holds the application's single JDBC connection. Created lazily from {@link PropertyUtil#getPropertyString()}
 * and closed once when the application shuts down (statements and result sets are closed after every
 * operation with try-with-resources).
 */
public final class DBConnection {

    private static Connection connection;

    private DBConnection() {
    }

    public static synchronized Connection getConnection() {
        try {
            if (connection == null || connection.isClosed()) {
                connection = DriverManager.getConnection(PropertyUtil.getPropertyString());
            }
            return connection;
        } catch (SQLException e) {
            throw new DatabaseException("Could not connect to the database: " + e.getMessage(), e);
        }
    }

    public static synchronized void closeConnection() {
        if (connection != null) {
            try {
                connection.close();
            } catch (SQLException e) {
                System.err.println("[db] error while closing the connection: " + e.getMessage());
            } finally {
                connection = null;
            }
        }
    }
}
