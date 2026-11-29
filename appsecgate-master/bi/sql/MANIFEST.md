# MANIFEST — bi dataset versioning (ADR-0026 §2.1)

**bi_dataset_version:** `0.1.1`

The version is stamped as a `COMMENT` on every view:
`SELECT obj_description('bi_funnel_daily'::regclass);`

## Checksums (sha256 of SQL files)

```text
5b292bb6aa08232ebe5a2b6fad6b69bb4eaf2390246572cffa3eb3fee1f1f72e  001_bi_role.sql
9ec24440540c194c71ef75b5807c5acb36a8e1d784b71bd9d88170d90b70c6b4  010_views_funnel.sql
7354733532a333125dcbbd5c22dc0820340230c4b5fc68d799ccf0b095f3f479  020_views_process.sql
```

Verified by `appsecgate-master/tests/test_bi_dataset.py`.

## Change log

| Version | Date | Change |
|---|---|---|
| 0.1.0 | 2026-11-28 | Initial dataset: `bi` schema, role `appsecgate_bi_reader`, funnel views (`bi_funnel_daily`, `bi_finding_state`, `bi_escalation_latency`, `bi_scan_runs`, `bi_triage_daily`), process views (`bi_noisy_rules`, `bi_suppression_debt`, `bi_local_catch`, `bi_audit_activity`). |
| 0.1.1 | 2026-11-29 | Category-taxonomy fixes found during corpus-300 validation (BI-CORPUS300): `cve`/`secret`/`iac` classification now falls back to the rule namespace when `scanner` is absent from the event payload (`CVE-`/`GHSA-` prefix → cve, `DS-\d+` → iac, gitleaks-style secret rule ids → secret, external semgrep/opengrep namespace → sast); `bi_finding_state` rule lookup prefers scanner-bearing events so the latest `discovered` event no longer masks the scanner. |
