# Datasource provisioning (ADR-0026 §3.2)

The dashboard (`dashboard.json`) targets a PostgreSQL datasource with uid
`appsecgate-bi`. Grafana is operator-deployed; this repo carries only the
documented placeholder configuration — no real hostnames, credentials, or
connection strings.

## Datasource settings

| Field | Value |
|---|---|
| Type | PostgreSQL |
| Name / uid | `appsecgate-bi` |
| Host | `<bi-db-host>:<port>` |
| Database | `<master-db>` |
| User | `appsecgate_bi_reader` |
| Password | from deployment env/secret manager (never in repo) |
| SSL mode | per deployment (`require` recommended) |
| TimescaleDB | not required |

The role `appsecgate_bi_reader` is created by `../sql/001_bi_role.sql`
(LOGIN, NOSUPERUSER, NOCREATEDB, NOCREATEROLE, NOINHERIT, NOBYPASSRLS,
CONNECTION LIMIT 10, `statement_timeout = 15s`, SELECT on schema `bi` only).

## File-based provisioning example

`provisioning/datasources/appsecgate-bi.yaml`:

```yaml
apiVersion: 1
datasources:
  - name: appsecgate-bi
    uid: appsecgate-bi
    type: postgres
    access: proxy
    url: <bi-db-host>:<port>
    database: <master-db>
    user: appsecgate_bi_reader
    secureJsonData:
      password: $__env{APPSECGATE_BI_READER_PASSWORD}
    jsonData:
      sslmode: require
      postgresVersion: 1600
      timescaledb: false
```

`provisioning/dashboards/appsecgate-bi.yaml`:

```yaml
apiVersion: 1
providers:
  - name: appsecgate-bi
    type: file
    disableDeletion: false
    updateIntervalSeconds: 60
    options:
      path: /etc/grafana/dashboards   # mount dashboard.json here
      foldersFromFilesStructure: false
```

## Version floor

`dashboard.json` targets Grafana 10+ (`schemaVersion: 39`). PostgreSQL 16+ is
assumed on the master side (ADR-0012).

## Operator deploy (docker-compose sketch, not committed with real values)

```yaml
services:
  grafana:
    image: grafana/grafana:10.4.0
    environment:
      APPSECGATE_BI_READER_PASSWORD: ${APPSECGATE_BI_READER_PASSWORD}
    volumes:
      - ./provisioning:/etc/grafana/provisioning:ro
      - ./dashboard.json:/etc/grafana/dashboards/dashboard.json:ro
```

The owner-approved logical alias `appsecgate-lab` may appear in example
screenshots only; it must not appear in provisioned configs.
