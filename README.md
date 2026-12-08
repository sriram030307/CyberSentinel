# CyberSentinel — Real-Time Security Event Correlation (SIEM) Platform

Console-based Java 21 + MySQL implementation of the Hexavarsity **CyberSentinel** case study for
Aegis Cyber Defense. Security events from simulated firewalls, servers and endpoints are correlated
against attack-pattern rules as they arrive (not in an hourly batch). The app keeps per-source
correlation state incrementally, detects log sources that go silent, pages on-call analysts for
Critical incidents and shows a live SOC dashboard.

| | |
|---|---|
| Track | Java — JDK 21 (virtual threads, records, switch expressions, pattern matching) |
| Database | MySQL 8.0.16+ (`CyberSentinelDB`) via JDBC / MySQL Connector/J |
| Tests | JUnit 5 + Mockito — 63 tests (56 unit + 7 database integration) |
| Build | Maven |

---

## 1. Project structure

```
CyberSentinel/
├── pom.xml
├── sql/
│   ├── 01_schema.sql              Sprint 1 - DDL: 6 tables, PK/FK/UNIQUE/CHECK/DEFAULT, index
│   ├── 02_sample_data.sql         Sprint 1 - 10 clients, 20 sources, 10 analysts, 11 rules, 236 events, 12 incidents
│   └── 03_constraint_tests.sql    Sprint 1 - valid + invalid row for every constraint (S1-T5)
├── docs/
│   ├── ER_Diagram.png / er_diagram.dot
│   ├── domain_demo_output.txt     Sprint 2 console demo output
│   ├── constraint_tests_output.txt
│   ├── sample_run_mysql.txt       live dashboard + menu session against MySQL
│   └── test_report.txt            full JUnit run (63/63 passing)
└── src/
    ├── main/java/
    │   ├── entity/      Client, LogSource, Analyst, SecurityEvent, Incident,
    │   │                CorrelationRule (abstract) -> SequenceRule, ThresholdRule, SilenceRule,
    │   │                Severity / SourceStatus / IncidentStatus enums, ClientIncidentCount (record)
    │   ├── dao/         ICyberSentinelService, CyberSentinelServiceImpl (JDBC),
    │   │                InMemoryCyberSentinelService (collections), CyberSentinelAnalytics
    │   ├── exception/   LogSourceNotFoundException, LogSourceOfflineException,
    │   │                IncidentNotFoundException, AnalystNotFoundException, DatabaseException
    │   ├── util/        PropertyUtil, DBConnection
    │   ├── pipeline/    producers, bounded queues, worker pool, sweep, aggregation, paging, metrics
    │   └── main/        MainModule (console app), LiveDashboard, DomainDemo
    ├── main/resources/  db.properties, app.properties
    └── test/java/tests/ unit + integration tests
```

`pipeline/` is the one package beyond the six layers in Section 2.2. The real-time machinery
(producers, queues, workers, scheduler, paging) is neither entity, dao nor util. Mixing it into
`dao` would hide the most important part of the case study.

---

## 2. Setup

### 2.1 Database
```bash
mysql -u root -p < sql/01_schema.sql        # creates CyberSentinelDB (drops it first if present)
mysql -u root -p < sql/02_sample_data.sql
mysql -u root -p --force < sql/03_constraint_tests.sql   # optional: constraint verification, rolled back
```
MySQL reports CHECK violations as error 3819 (MariaDB uses 4025).

### 2.2 Connection settings
Edit `src/main/resources/db.properties`. Credentials live only here, never in code:
```properties
hostname=localhost
port=3306
dbname=CyberSentinelDB
username=root
password=your_mysql_password
params=rewriteBatchedStatements=true&useSSL=false&allowPublicKeyRetrieval=true
```
A `db.properties` in the working directory overrides the classpath copy, and so does
`-Dcybersentinel.db.config=/path/to/file`.

### 2.3 Build and run
```bash
mvn clean package                          # compiles, runs the unit tests, builds target/cybersentinel.jar
java -jar target/cybersentinel.jar         # live dashboard against MySQL
java -jar target/cybersentinel.jar --in-memory     # same pipeline, no database needed
java -jar target/cybersentinel.jar --no-simulation # no simulated producers - use this to run
                                                   # "Evaluate correlation" on the sample attacks
java -jar target/cybersentinel.jar --domain-demo   # Sprint 2 domain-model demo (no database)
```
In IntelliJ, run `main.MainModule` with the same program arguments. IntelliJ's run console does not
clear the screen, so set `dashboard.clear.screen=false` in `app.properties` there.

### 2.4 Using the console
The dashboard refreshes every 3 s and shows:
1. per-client open incidents and event rate
2. events-ingested-per-second throughput
3. the 5 most recent incidents with unacknowledged time
4. the on-call paging log

Press **ENTER** to open the menu. The pipeline keeps running in the background while you use it:

| # | Option |
|---|---|
| 1 / 2 | Assign / close an incident by ID |
| 3 | Evaluate correlation for a source (try sources 1, 3, 5, 11, 13, 15, 17 with `--no-simulation`; source 7 is the "beyond the window" case; source 9 is offline) |
| 4 / 5 | Suppress / reactivate a log source |
| 6 / 7 | Register a log source / add or update a rule |
| 8 | Analytics: sources by status, incidents by severity, silent sources, top affected clients |
| 9 | List incidents, analysts, sources, rules |
| 10 | Back to the live dashboard |
| 0 | Exit (flushes buffered events) |

`app.properties` controls the simulation. The values follow the case study: sweep every 30 s,
silent after 300 s. `simulation.silent.source.ids=4` never starts source 4's producer, so the sweep
catches it after 5 minutes. **For a short demo, set `sweep.stale.after.seconds=20` and
`sweep.period.seconds=5`.**

### 2.5 Screenshots

| | |
|---|---|
| Live SOC dashboard (MySQL) | ![Live dashboard](docs/screenshots/01_dashboard.png) |
| Menu: assigning and closing an incident | ![Assign and close](docs/screenshots/02_assign_close.png) |
| Menu: analytics (option 8) | ![Analytics](docs/screenshots/03_analytics.png) |
| Exception handled: evaluating an offline source | ![Offline source](docs/screenshots/04_offline_exception.png) |
| Full JUnit 5 run: 63/63 passing (TC01-TC10, latency, MySQL integration) | ![Tests passing](docs/screenshots/05_tests_passing.png) |

---

## 3. Tests

```bash
mvn test                                                     # 56 unit tests, no database needed
mvn test -Dcybersentinel.it=true \
         -Dcybersentinel.db.config=src/test/resources/db-test.properties   # + 7 MySQL integration tests
```
The integration tests drop and recreate the database named in `db-test.properties`
(`CyberSentinelTestDB` by default), so point them at a separate database, never your demo one.

| Case | Test |
|---|---|
| TC01 single benign event → no incident | `CorrelationEngineTest.tc01_…` |
| TC02 attack inside window → incident | `CorrelationEngineTest.tc02_…` |
| TC03 same sequence beyond window → none | `CorrelationEngineTest.tc03_…`, data-driven `CorrelationRuleTest.sequenceWindowBoundary` |
| TC04 source silent 5 min → offline + alert | `SilentSourceSweepTest.tc04_…` (test clock, no waiting) |
| TC05 unknown source → `LogSourceNotFoundException` | `ExceptionTest.tc05_…` (+ valid input does not throw) |
| TC06 offline source → `LogSourceOfflineException`, type **and** message | `ExceptionTest.tc06_…` |
| TC07 mixed `List<CorrelationRule>`, no type checks | `CorrelationRuleTest.tc07_…` |
| TC08 analytics: normal / empty / ties | `AnalyticsTest.tc08_…` |
| TC09 raise via mocked dao, persisted once | `ServiceMockTest.tc09_…` (Mockito `verify(times(1))`) |
| TC10 5,000 events/s, 200 sources, < 10 s | `LatencyLoadTest.tc10_latencyUnderLoad` |

Data-driven tests: `sequenceWindowBoundary` (5 values) and `thresholdCountBoundary` (4 values).

**Measured results** (2-core cloud VM; see `docs/test_report.txt`):

| Run | Throughput | Attacks detected | Worst attack → incident latency |
|---|---|---|---|
| TC10 (in-memory dao) | 5,063 events/s | 32 / 32 | 1.9 ms |
| Same load, real database | 4,996 events/s, all rows persisted | 20 / 20 | 4.4 ms |

---

## 4. Design notes (what to explain in the demo)

**Incremental correlation.** Each rule creates a small per-source `State`.
- `ThresholdRule` keeps a deque of matching timestamps and evicts old ones.
- `SequenceRule` keeps, for each step position, the latest start time of a partial match. Keeping
  only the latest start is enough, because a later start always leaves more of the window for the
  remaining steps.

Each event costs O(rules × steps), whatever the history size. `CorrelationRule.matches(list)`
replays a list through the same state, so the menu's EvaluateCorrelation and the live pipeline
share one implementation.

**Partitioned bounded queues.** Events are routed to `ArrayBlockingQueue` partitions by
`SourceID`, with one worker per partition.
- Per-source event order is preserved.
- Per-source state is owned by a single thread, so it needs no locks.
- A full queue blocks the producer (back-pressure) instead of dropping events.

**Virtual threads.** One `SecurityEventProducer` per log source, each on `Thread.ofVirtual()`.
Inter-arrival times are exponential (a Poisson stream) around the configured rate.

**Scheduled sweep.** A `ScheduledExecutorService` runs every 30 s. Any Active source silent for
5 min is marked Offline and gets a Low "Log Source Silent" incident. Both changes happen in one
transaction.

**Concurrent aggregation and paging.**
- Dashboard summaries: one `CompletableFuture` per client, joined with `allOf`.
- Critical incidents: the on-call analyst is paged on SMS, Email and Slack concurrently. With no
  acknowledgement within 3 s, the pager escalates to the secondary analyst. The analyst who
  acknowledges gets the incident assigned.

**Persistence.**
- Every statement is a `PreparedStatement`.
- Events are buffered and written with `addBatch` / `executeBatch` in one transaction per flush
  (every 1 s or 500 events).
- The silent-source alert (UPDATE LogSource + INSERT Incident) is a transaction that rolls back as a
  whole. `CyberSentinelServiceImplDbTest` proves this with a forced FK failure.
- Lower-level errors are wrapped in `DatabaseException(message, cause)`, so the cause is kept.

**One static connection.** The case study mandates it. A JDBC connection can't safely run
concurrent transactions, so the service serialises its use with a `ReentrantLock`. Batching keeps
that from being a bottleneck: about 10 round-trips per second at 5,000 events/s.

### Additions beyond the brief (and why)
| Addition | Reason |
|---|---|
| `LogSource.StatusReason`, `Incident.ResolutionNotes` (nullable columns) | `SuppressLogSource(reason)` and `CloseIncident(notes)` take text that the given schema had nowhere to store |
| `PatternDescription` grammar `SEQUENCE: A -> B`, `THRESHOLD: 5 x TYPE`, `SILENCE: …` | Stores the rule subtype and its parameters without changing the given columns |
| `SilenceRule` subtype + rule 11 "Log Source Silent" | `Incident.RuleID` is NOT NULL, so silent-source incidents need a rule to point to |
| `IncidentNotFoundException`, `AnalystNotFoundException`, `DatabaseException` | Clear handling for bad IDs in the menu and for wrapped DB errors; each has a test |
| Extra interface methods (`flushEvents`, `raiseSilentSourceIncident`, getters …) | Needed by the pipeline and console; the 8 required methods are listed first |
| `InMemoryCyberSentinelService` | S3-T6: run the pipeline before the database is connected; lets tests run without MySQL |

---

## 5. Deliverables checklist (Section 7)

| # | Deliverable | Where |
|---|---|---|
| 1 | ER diagram, SQL scripts, sample data | `docs/ER_Diagram.png`, `sql/` |
| 2 | Entity classes | `entity/` |
| 3 | Class hierarchy, business rules, domain demo | `CorrelationRule` → `SequenceRule` / `ThresholdRule` / `SilenceRule`; `--domain-demo` |
| 4 | `ICyberSentinelService` with the 8 methods | `dao/ICyberSentinelService.java` |
| 5 | 2 custom exceptions thrown and handled | `exception/`, handled in `MainModule.menu()` |
| 6 | Stream, sweep, aggregation, fan-out | `pipeline/` |
| 7 | Settings file, PropertyUtil, DBConnection | `db.properties`, `util/` |
| 8 | `CyberSentinelServiceImpl`, parameterised queries | `dao/CyberSentinelServiceImpl.java` |
| 9 | Console dashboard + menu | `main/MainModule.java`, `main/LiveDashboard.java` |
| 10 | TC01–TC10 passing incl. latency | `src/test/java/tests/`, `docs/test_report.txt` |
| 11 | README | this file |
| 12 | Layered structure + Java naming | see §1 |
| 13 | Submission | push to GitHub (tag `sprint-1` … `sprint-4`) or zip |
