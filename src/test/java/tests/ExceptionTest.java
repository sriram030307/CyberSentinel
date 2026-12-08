package tests;

import dao.InMemoryCyberSentinelService;
import entity.Incident;
import entity.Severity;
import exception.AnalystNotFoundException;
import exception.DatabaseException;
import exception.IncidentNotFoundException;
import exception.LogSourceNotFoundException;
import exception.LogSourceOfflineException;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.sql.SQLException;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static tests.TestData.T0;

/** Every custom exception: raised under its condition, not raised for valid input. */
class ExceptionTest {

    private InMemoryCyberSentinelService service;

    @BeforeEach
    void setUp() {
        service = TestData.service();
    }

    @Test
    @DisplayName("TC05 - ingesting an event for an unknown source raises LogSourceNotFoundException")
    void tc05_ingestForUnknownSource_throwsLogSourceNotFound() {
        LogSourceNotFoundException e = assertThrows(LogSourceNotFoundException.class,
                () -> service.ingestEvent(999, "HEARTBEAT", Severity.LOW, "x", T0));
        assertEquals(999, e.getSourceId());
    }

    @Test
    void tc05_ingestForKnownSource_doesNotThrow() {
        assertDoesNotThrow(() -> service.ingestEvent(1, "HEARTBEAT", Severity.LOW, "x", T0));
    }

    @Test
    @DisplayName("TC06 - evaluating an offline source raises LogSourceOfflineException (type and message)")
    void tc06_evaluateOfflineSource_throwsWithTypeAndMessage() throws Exception {
        service.raiseSilentSourceIncident(1, TestData.SILENCE_RULE);       // marks source 1 Offline

        LogSourceOfflineException e = assertThrows(LogSourceOfflineException.class,
                () -> service.evaluateCorrelation(1));

        assertEquals("Log source 1 (northwind-fw-01) is offline; correlation cannot be evaluated", e.getMessage());
    }

    @Test
    void tc06_evaluateActiveSource_doesNotThrow() {
        assertDoesNotThrow(() -> service.evaluateCorrelation(1));
    }

    @Test
    void lookupOfUnknownSource_throwsLogSourceNotFound() {
        assertThrows(LogSourceNotFoundException.class, () -> service.evaluateCorrelation(42));
        assertThrows(LogSourceNotFoundException.class, () -> service.suppressLogSource(42, "noise"));
    }

    @Test
    void closeUnknownIncident_throwsIncidentNotFound_validOneDoesNot() {
        IncidentNotFoundException e = assertThrows(IncidentNotFoundException.class,
                () -> service.closeIncident(77, "done"));
        assertEquals("Incident with ID 77 does not exist", e.getMessage());

        Incident i = service.raiseIncident(1, TestData.CHAIN_RULE, Severity.HIGH);
        assertDoesNotThrow(() -> service.closeIncident(i.getIncidentId(), "false positive"));
    }

    @Test
    void assignToUnknownAnalyst_throwsAnalystNotFound_validOneDoesNot() {
        Incident i = service.raiseIncident(1, TestData.CHAIN_RULE, Severity.HIGH);
        AnalystNotFoundException e = assertThrows(AnalystNotFoundException.class,
                () -> service.assignIncident(i.getIncidentId(), 99));
        assertEquals("Analyst with ID 99 does not exist", e.getMessage());
        assertDoesNotThrow(() -> service.assignIncident(i.getIncidentId(), 1));
    }

    @Test
    void closingAClosedIncident_isRejectedByTheDomainRule() throws Exception {
        Incident i = service.raiseIncident(1, TestData.CHAIN_RULE, Severity.HIGH);
        service.closeIncident(i.getIncidentId(), "fixed");
        IllegalStateException e = assertThrows(IllegalStateException.class,
                () -> service.closeIncident(i.getIncidentId(), "again"));
        assertEquals("Incident " + i.getIncidentId() + " is already closed", e.getMessage());
    }

    @Test
    void databaseException_keepsTheOriginalCause() {
        SQLException cause = new SQLException("Communications link failure");
        DatabaseException e = new DatabaseException("Could not connect to the database", cause);
        assertSame(cause, e.getCause());
    }
}
