package tests;

import dao.CyberSentinelServiceImpl;
import entity.Incident;
import entity.IncidentStatus;
import entity.LogSource;
import entity.Severity;
import entity.SourceStatus;
import exception.DatabaseException;
import exception.LogSourceNotFoundException;
import exception.LogSourceOfflineException;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import util.DBConnection;
import util.PropertyUtil;

import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.time.LocalDateTime;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Integration tests of the JDBC implementation against a real MySQL database (S4-T9).
 * Skipped unless run with -Dcybersentinel.it=true. Each test rebuilds the database from the sql/ scripts,
 * so tests can run in any order. Point -Dcybersentinel.db.config at a settings file for a TEST database:
 *
 * <pre>mvn test -Dcybersentinel.it=true -Dcybersentinel.db.config=src/test/resources/db-test.properties</pre>
 */
@Tag("integration")
class CyberSentinelServiceImplDbTest {

    private CyberSentinelServiceImpl service;
    private Connection connection;

    @BeforeEach
    void resetDatabase() throws Exception {
        Assumptions.assumeTrue(Boolean.getBoolean("cybersentinel.it"), "integration tests disabled");
        String dbName = createDatabaseIfMissing();
        connection = DBConnection.getConnection();
        runScript(Path.of("sql/01_schema.sql"), dbName);
        runScript(Path.of("sql/02_sample_data.sql"), dbName);
        service = new CyberSentinelServiceImpl(100);
    }

    @AfterAll
    static void close() {
        DBConnection.closeConnection();
    }

    @Test
    void tc05_ingestForUnknownSource_throws_knownSourceDoesNot() throws Exception {
        assertThrows(LogSourceNotFoundException.class,
                () -> service.ingestEvent(9999, "HEARTBEAT", Severity.LOW, "x", LocalDateTime.now()));
        service.ingestEvent(1, "HEARTBEAT", Severity.LOW, "x", LocalDateTime.now());
    }

    @Test
    void tc06_evaluateOfflineSource_throwsWithTypeAndMessage() throws Exception {
        LogSource offline = service.getLogSource(9);
        assertEquals(SourceStatus.OFFLINE, offline.getStatus());

        LogSourceOfflineException e = assertThrows(LogSourceOfflineException.class, () -> service.evaluateCorrelation(9));
        assertEquals("Log source 9 (" + offline.getSourceName() + ") is offline; correlation cannot be evaluated",
                e.getMessage());
    }

    @Test
    void evaluateCorrelation_sampleAttack_raisesIncident_andSpreadSequenceDoesNot() throws Exception {
        int before = count("SELECT COUNT(*) FROM Incident");

        List<Incident> chain = service.evaluateCorrelation(1);       // credential chain in the sample data
        List<Incident> spread = service.evaluateCorrelation(7);      // ransomware steps 10 min apart (TC03)

        assertEquals(List.of(2), chain.stream().map(Incident::getRuleId).toList());
        assertEquals(Severity.CRITICAL, chain.get(0).getSeverity());
        assertTrue(spread.isEmpty());
        assertEquals(before + 1, count("SELECT COUNT(*) FROM Incident"));
    }

    @Test
    void ingestedEvents_areWrittenInBatches() throws Exception {
        int before = count("SELECT COUNT(*) FROM SecurityEvent");
        for (int i = 0; i < 250; i++) {
            service.ingestEvent(2, "HEARTBEAT", Severity.LOW, "batch " + i, LocalDateTime.now());
        }
        assertEquals(before + 200, count("SELECT COUNT(*) FROM SecurityEvent"), "two full batches of 100 flushed");
        service.flushEvents();
        assertEquals(before + 250, count("SELECT COUNT(*) FROM SecurityEvent"));
    }

    @Test
    void raiseAssignClose_roundTrip() throws Exception {
        Incident raised = service.raiseIncident(3, 1, Severity.HIGH);
        service.assignIncident(raised.getIncidentId(), 4);
        service.closeIncident(raised.getIncidentId(), "Confirmed pen-test traffic");

        Incident stored = service.getIncident(raised.getIncidentId());
        assertEquals(IncidentStatus.CLOSED, stored.getStatus());
        assertEquals(4, stored.getAssignedAnalystId());
        assertEquals("Confirmed pen-test traffic", stored.getResolutionNotes());
    }

    @Test
    void silentSourceIncident_updatesSourceAndInsertsIncidentAtomically() throws Exception {
        Incident alert = service.raiseSilentSourceIncident(2, 11);
        assertEquals(SourceStatus.OFFLINE, service.getLogSource(2).getStatus());
        assertEquals(Severity.LOW, service.getIncident(alert.getIncidentId()).getSeverity());

        // rule 9999 violates the foreign key -> the whole transaction rolls back, source 3 stays Active
        int before = count("SELECT COUNT(*) FROM Incident");
        DatabaseException e = assertThrows(DatabaseException.class, () -> service.raiseSilentSourceIncident(3, 9999));
        assertInstanceOf(SQLException.class, e.getCause(), "the original database error is kept as the cause");
        assertEquals(SourceStatus.ACTIVE, service.getLogSource(3).getStatus());
        assertEquals(before, count("SELECT COUNT(*) FROM Incident"));
    }

    @Test
    void suppressAndRegister_persist() throws Exception {
        service.suppressLogSource(5, "Scheduled vulnerability scan");
        LogSource suppressed = service.getLogSource(5);
        assertEquals(SourceStatus.SUPPRESSED, suppressed.getStatus());
        assertEquals("Scheduled vulnerability scan", suppressed.getStatusReason());

        LogSource created = service.registerLogSource(new LogSource(0, 2, "kaveri-ep-21", "Endpoint", SourceStatus.ACTIVE));
        assertTrue(created.getSourceId() > 20);
        assertEquals("kaveri-ep-21", service.getLogSource(created.getSourceId()).getSourceName());
    }

    // ---- helpers ------------------------------------------------------------

    private int count(String sql) throws SQLException {
        try (PreparedStatement ps = connection.prepareStatement(sql); ResultSet rs = ps.executeQuery()) {
            rs.next();
            return rs.getInt(1);
        }
    }

    /** The static connection needs its database to exist, so create it first through a server-level connection. */
    private static String createDatabaseIfMissing() throws SQLException {
        String url = PropertyUtil.getPropertyString();
        Matcher m = Pattern.compile("^(jdbc:mysql://[^/]+/)([^?]+)(\\?.*)$").matcher(url);
        if (!m.matches()) {
            throw new IllegalStateException("Unexpected connection string format");
        }
        try (Connection server = DriverManager.getConnection(m.group(1) + m.group(3));
             Statement st = server.createStatement()) {
            st.execute("CREATE DATABASE IF NOT EXISTS " + m.group(2));
        }
        return m.group(2);
    }

    /** Runs a .sql script statement by statement, targeting the test database name. */
    private void runScript(Path script, String dbName) throws Exception {
        StringBuilder sql = new StringBuilder();
        for (String line : Files.readAllLines(script)) {
            if (!line.trim().startsWith("--")) {
                sql.append(line).append('\n');
            }
        }
        String text = sql.toString().replace("CyberSentinelDB", dbName);
        try (Statement st = connection.createStatement()) {
            for (String statement : text.split(";\\s*\\n")) {
                if (!statement.isBlank()) {
                    st.execute(statement);
                }
            }
        }
    }
}
