# MANIFEST — bi dataset versioning (ADR-0026 §2.1)

**bi_dataset_version:** `0.1.0`

The version is stamped as a `COMMENT` on every view:
`SELECT obj_description('bi_funnel_daily'::regclass);`

## Checksums (sha256 of SQL files)

```text
5b292bb6aa08232ebe5a2b6fad6b69bb4eaf2390246572cffa3eb3fee1f1f72e  001_bi_role.sql
face01097d21e3b36f8adb6fc75abf0c8f5a4dc261f7a1d2f2c69881a899d0ed  010_views_funnel.sql
eeeec1d51fb9de0dd326d9f291fcd81387b4e1dec7aa77f339f51258570b5860  020_views_process.sql
```

Verified by `appsecgate-master/tests/test_bi_dataset.py`.

## Change log

| Version | Date | Change |
|---|---|---|
| 0.1.0 | 2026-11-28 | Initial dataset: `bi` schema, role `appsecgate_bi_reader`, funnel views (`bi_funnel_daily`, `bi_finding_state`, `bi_escalation_latency`, `bi_scan_runs`, `bi_triage_daily`), process views (`bi_noisy_rules`, `bi_suppression_debt`, `bi_local_catch`, `bi_audit_activity`). |
