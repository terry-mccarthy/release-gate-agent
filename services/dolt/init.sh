#!/bin/bash
set -e

dolt config --global --add user.email "validator@rbcr.local"
dolt config --global --add user.name "RBCR Validator"

DATADIR=/doltdata/harness
mkdir -p "$DATADIR"
cd "$DATADIR"

if [ ! -d .dolt ]; then
    dolt init
fi

dolt sql << 'SQL'
CREATE TABLE IF NOT EXISTS audit_log (
    id              BIGINT AUTO_INCREMENT PRIMARY KEY,
    agent_id        VARCHAR(64)  NOT NULL,
    tool_name       VARCHAR(128) NOT NULL,
    server_id       VARCHAR(64),
    request_hash    VARCHAR(64),
    response_hash   VARCHAR(64),
    policy_decision VARCHAR(8)   NOT NULL,
    policy_rule     VARCHAR(128),
    timestamp_ms    BIGINT       NOT NULL,
    latency_ms      INT
);

CREATE TABLE IF NOT EXISTS verdict_log (
    id                  BIGINT AUTO_INCREMENT PRIMARY KEY,
    agent_id            VARCHAR(64)  NOT NULL,
    request_hash        VARCHAR(64),
    thread_id           VARCHAR(128),
    verdict             VARCHAR(16)  NOT NULL,
    risk_profile        VARCHAR(16),
    policy_version      VARCHAR(128),
    policy_commit_hash  VARCHAR(64),
    diff_lines          INT,
    checks_json         JSON,
    timestamp_ms        BIGINT       NOT NULL
);
SQL

dolt add -A && dolt commit -m "init: audit_log schema" || echo "(schema already committed, skipping)"

dolt sql-server --host 0.0.0.0 --port 3306 &
SERVER_PID=$!

echo "Waiting for Dolt SQL server to start..."
for i in $(seq 1 30); do
    if mysql -h 127.0.0.1 -P 3306 -u root --connect-timeout=2 -e "SELECT 1" > /dev/null 2>&1; then
        echo "Dolt SQL server is ready."
        break
    fi
    echo "  attempt $i/30 — not ready yet, sleeping 1s"
    sleep 1
done

mysql -h 127.0.0.1 -P 3306 -u root << 'SQL'
CREATE USER IF NOT EXISTS 'root'@'%' IDENTIFIED BY 'root';
GRANT ALL PRIVILEGES ON *.* TO 'root'@'%' WITH GRANT OPTION;
CREATE USER IF NOT EXISTS 'harness'@'%' IDENTIFIED BY 'harness';
GRANT SELECT, INSERT ON harness.audit_log TO 'harness'@'%';
GRANT SELECT, INSERT ON harness.verdict_log TO 'harness'@'%';
GRANT SELECT ON harness.dolt_log TO 'harness'@'%';
GRANT SELECT ON harness.dolt_diff_audit_log TO 'harness'@'%';
SQL

echo "Dolt init complete."
wait "$SERVER_PID"
