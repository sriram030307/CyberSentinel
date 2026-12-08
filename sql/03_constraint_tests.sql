-- =====================================================================
-- CyberSentinel - Sprint 1 (S1-T5) : schema verification
-- One VALID and one INVALID row for every unique, check, default and
-- foreign-key constraint. Run with --force so the script continues past
-- the expected errors:
--     mysql -u root -p --force < sql/03_constraint_tests.sql
-- Everything runs inside a transaction and is rolled back at the end,
-- so the sample data is left untouched.
-- =====================================================================
USE CyberSentinelDB;
START TRANSACTION;

-- ---------------- Client ------------------------------------------------
SELECT 'C1 VALID  : client with a name is accepted' AS test;
INSERT INTO Client (CompanyName) VALUES ('Verification Client Pvt Ltd');
SELECT 'C2 INVALID: NULL CompanyName -> expect ERROR 1048 (NOT NULL)' AS test;
INSERT INTO Client (CompanyName) VALUES (NULL);
SELECT 'C3 INVALID: blank CompanyName -> expect ERROR 3819 (MySQL) or 4025 (MariaDB) (chk_client_name)' AS test;
INSERT INTO Client (CompanyName) VALUES ('   ');

-- ---------------- LogSource ---------------------------------------------
SELECT 'L1 VALID  : Status omitted -> DEFAULT Active is applied' AS test;
INSERT INTO LogSource (ClientID, SourceName, SourceType) VALUES (1, 'verify-fw-99', 'Firewall');
SELECT SourceName, Status AS default_status FROM LogSource WHERE SourceName = 'verify-fw-99';
SELECT 'L2 INVALID: Status Broken -> expect ERROR 3819 (MySQL) or 4025 (MariaDB) (chk_logsource_status)' AS test;
INSERT INTO LogSource (ClientID, SourceName, SourceType, Status) VALUES (1, 'verify-fw-98', 'Firewall', 'Broken');
SELECT 'L3 INVALID: ClientID 9999 does not exist -> expect ERROR 1452 (fk_logsource_client)' AS test;
INSERT INTO LogSource (ClientID, SourceName, SourceType) VALUES (9999, 'verify-fw-97', 'Firewall');

-- ---------------- Analyst -----------------------------------------------
SELECT 'A1 VALID  : new unique email accepted' AS test;
INSERT INTO Analyst (FirstName, LastName, Email) VALUES ('Test', 'Analyst', 'test.analyst@aegiscyber.com');
SELECT 'A2 INVALID: duplicate email -> expect ERROR 1062 (uq_analyst_email)' AS test;
INSERT INTO Analyst (FirstName, LastName, Email) VALUES ('Dup', 'Analyst', 'arjun.mehta@aegiscyber.com');
SELECT 'A3 INVALID: malformed email -> expect ERROR 3819 (MySQL) or 4025 (MariaDB) (chk_analyst_email)' AS test;
INSERT INTO Analyst (FirstName, LastName, Email) VALUES ('Bad', 'Email', 'not-an-email');

-- ---------------- SecurityEvent -----------------------------------------
SELECT 'E1 VALID  : event for an existing source with a known severity' AS test;
INSERT INTO SecurityEvent (SourceID, EventType, Severity, RawMessage, OccurredAt)
VALUES (1, 'HEARTBEAT', 'Low', 'verification heartbeat', NOW(6));
SELECT 'E2 INVALID: Severity Extreme -> expect ERROR 3819 (MySQL) or 4025 (MariaDB) (chk_event_severity)' AS test;
INSERT INTO SecurityEvent (SourceID, EventType, Severity, RawMessage, OccurredAt)
VALUES (1, 'HEARTBEAT', 'Extreme', 'bad severity', NOW(6));
SELECT 'E3 INVALID: SourceID 9999 does not exist -> expect ERROR 1452 (fk_event_source)' AS test;
INSERT INTO SecurityEvent (SourceID, EventType, Severity, RawMessage, OccurredAt)
VALUES (9999, 'HEARTBEAT', 'Low', 'orphan event', NOW(6));

-- ---------------- CorrelationRule ---------------------------------------
SELECT 'R1 VALID  : Active omitted -> DEFAULT TRUE is applied' AS test;
INSERT INTO CorrelationRule (RuleName, PatternDescription, WindowSeconds)
VALUES ('Verification Rule', 'THRESHOLD: 3 x TEST_EVENT', 30);
SELECT RuleName, Active AS default_active FROM CorrelationRule WHERE RuleName = 'Verification Rule';
SELECT 'R2 INVALID: WindowSeconds 0 -> expect ERROR 3819 (MySQL) or 4025 (MariaDB) (chk_rule_window)' AS test;
INSERT INTO CorrelationRule (RuleName, PatternDescription, WindowSeconds)
VALUES ('Zero Window Rule', 'THRESHOLD: 3 x TEST_EVENT', 0);
SELECT 'R3 INVALID: duplicate RuleName -> expect ERROR 1062 (uq_rule_name)' AS test;
INSERT INTO CorrelationRule (RuleName, PatternDescription, WindowSeconds)
VALUES ('Brute Force Login', 'THRESHOLD: 5 x LOGIN_FAILED', 60);

-- ---------------- Incident ----------------------------------------------
SELECT 'I1 VALID  : Status and RaisedAt omitted -> DEFAULT Open and current time' AS test;
INSERT INTO Incident (ClientID, RuleID, Severity) VALUES (1, 1, 'High');
SELECT IncidentID, Status AS default_status, RaisedAt AS default_raised_at
FROM Incident ORDER BY IncidentID DESC LIMIT 1;
SELECT 'I2 INVALID: Status Pending -> expect ERROR 3819 (MySQL) or 4025 (MariaDB) (chk_incident_status)' AS test;
INSERT INTO Incident (ClientID, RuleID, Severity, Status) VALUES (1, 1, 'High', 'Pending');
SELECT 'I3 INVALID: RuleID 9999 -> expect ERROR 1452 (fk_incident_rule)' AS test;
INSERT INTO Incident (ClientID, RuleID, Severity) VALUES (1, 9999, 'High');
SELECT 'I4 INVALID: AssignedAnalystID 9999 -> expect ERROR 1452 (fk_incident_analyst)' AS test;
INSERT INTO Incident (ClientID, RuleID, Severity, AssignedAnalystID) VALUES (1, 1, 'High', 9999);
SELECT 'I5 INVALID: ClientID 9999 -> expect ERROR 1452 (fk_incident_client)' AS test;
INSERT INTO Incident (ClientID, RuleID, Severity) VALUES (9999, 1, 'High');

-- ---------------- Referential integrity on delete -----------------------
SELECT 'D1 INVALID: delete a client that still has log sources -> expect ERROR 1451' AS test;
DELETE FROM Client WHERE ClientID = 1;

ROLLBACK;
SELECT 'Verification finished - all changes rolled back' AS test;
