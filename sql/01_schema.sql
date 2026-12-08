-- =====================================================================
-- CyberSentinel - Real-Time Security Event Correlation (SIEM) Platform
-- Sprint 1 : Database schema (MySQL 8.0.16+ ; CHECK constraints enforced)
-- =====================================================================
-- Re-runnable: drops and recreates the whole database.

DROP DATABASE IF EXISTS CyberSentinelDB;
CREATE DATABASE CyberSentinelDB;
USE CyberSentinelDB;

-- ---------------------------------------------------------------------
-- 1. Client : a company whose logs Aegis Cyber Defense monitors
-- ---------------------------------------------------------------------
CREATE TABLE Client (
    ClientID     INT          NOT NULL AUTO_INCREMENT,
    CompanyName  VARCHAR(100) NOT NULL,
    CONSTRAINT pk_client PRIMARY KEY (ClientID),
    CONSTRAINT chk_client_name CHECK (CHAR_LENGTH(TRIM(CompanyName)) > 0)
);

-- ---------------------------------------------------------------------
-- 2. LogSource : a firewall / server / endpoint that ships events
--    StatusReason is an extension column: it stores the reason given to
--    SuppressLogSource() and the "went silent" note set by the sweep.
-- ---------------------------------------------------------------------
CREATE TABLE LogSource (
    SourceID     INT          NOT NULL AUTO_INCREMENT,
    ClientID     INT          NOT NULL,
    SourceName   VARCHAR(100) NOT NULL,
    SourceType   VARCHAR(30)  NOT NULL,
    Status       VARCHAR(20)  NOT NULL DEFAULT 'Active',
    StatusReason VARCHAR(200) NULL,
    CONSTRAINT pk_logsource PRIMARY KEY (SourceID),
    CONSTRAINT fk_logsource_client FOREIGN KEY (ClientID) REFERENCES Client (ClientID),
    CONSTRAINT chk_logsource_status CHECK (Status IN ('Active', 'Offline', 'Suppressed'))
);

-- ---------------------------------------------------------------------
-- 3. Analyst : SOC analyst who is paged for and works incidents
-- ---------------------------------------------------------------------
CREATE TABLE Analyst (
    AnalystID  INT          NOT NULL AUTO_INCREMENT,
    FirstName  VARCHAR(50)  NOT NULL,
    LastName   VARCHAR(50)  NOT NULL,
    Email      VARCHAR(100) NOT NULL,
    CONSTRAINT pk_analyst PRIMARY KEY (AnalystID),
    CONSTRAINT uq_analyst_email UNIQUE (Email),
    CONSTRAINT chk_analyst_email CHECK (Email LIKE '%_@_%._%')
);

-- ---------------------------------------------------------------------
-- 4. SecurityEvent : the highest-volume table
-- ---------------------------------------------------------------------
CREATE TABLE SecurityEvent (
    EventID     BIGINT       NOT NULL AUTO_INCREMENT,
    SourceID    INT          NOT NULL,
    EventType   VARCHAR(50)  NOT NULL,
    Severity    VARCHAR(20)  NOT NULL,
    RawMessage  VARCHAR(500) NULL,
    OccurredAt  DATETIME(6)  NOT NULL,
    CONSTRAINT pk_securityevent PRIMARY KEY (EventID),
    CONSTRAINT fk_event_source FOREIGN KEY (SourceID) REFERENCES LogSource (SourceID),
    CONSTRAINT chk_event_severity CHECK (Severity IN ('Low', 'Medium', 'High', 'Critical')),
    INDEX idx_event_source_time (SourceID, OccurredAt)
);

-- ---------------------------------------------------------------------
-- 5. CorrelationRule : attack pattern evaluated against event streams
--    PatternDescription uses a small grammar parsed by the application:
--      SEQUENCE: A -> B -> C      (events must occur in this order)
--      THRESHOLD: 5 x LOGIN_FAILED (N events of a type in the window)
--      SILENCE: ...               (raised by the silent-source sweep)
-- ---------------------------------------------------------------------
CREATE TABLE CorrelationRule (
    RuleID              INT          NOT NULL AUTO_INCREMENT,
    RuleName            VARCHAR(100) NOT NULL,
    PatternDescription  VARCHAR(300) NOT NULL,
    WindowSeconds       INT          NOT NULL,
    Active              BOOLEAN      NOT NULL DEFAULT TRUE,
    CONSTRAINT pk_correlationrule PRIMARY KEY (RuleID),
    CONSTRAINT uq_rule_name UNIQUE (RuleName),
    CONSTRAINT chk_rule_window CHECK (WindowSeconds > 0)
);

-- ---------------------------------------------------------------------
-- 6. Incident : raised when a rule fires (or a source goes silent)
--    ResolutionNotes is an extension column filled by CloseIncident().
-- ---------------------------------------------------------------------
CREATE TABLE Incident (
    IncidentID         INT          NOT NULL AUTO_INCREMENT,
    ClientID           INT          NOT NULL,
    RuleID             INT          NOT NULL,
    Severity           VARCHAR(20)  NOT NULL,
    RaisedAt           DATETIME(6)  NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    Status             VARCHAR(20)  NOT NULL DEFAULT 'Open',
    AssignedAnalystID  INT          NULL,
    ResolutionNotes    VARCHAR(500) NULL,
    CONSTRAINT pk_incident PRIMARY KEY (IncidentID),
    CONSTRAINT fk_incident_client  FOREIGN KEY (ClientID) REFERENCES Client (ClientID),
    CONSTRAINT fk_incident_rule    FOREIGN KEY (RuleID) REFERENCES CorrelationRule (RuleID),
    CONSTRAINT fk_incident_analyst FOREIGN KEY (AssignedAnalystID) REFERENCES Analyst (AnalystID),
    CONSTRAINT chk_incident_severity CHECK (Severity IN ('Low', 'Medium', 'High', 'Critical')),
    CONSTRAINT chk_incident_status   CHECK (Status IN ('Open', 'Assigned', 'Closed')),
    INDEX idx_incident_status_time (Status, RaisedAt)
);
