# Hunting Rules Index

_Auto-generated on 2026-12-17T12:47:52Z by `scripts/sync_sources.py reindex`._

## Summary

- **Active synced hunting rules:** 5
- **Hunt lead / lab rules:** 3
- **Staged rules (needs review):** 0
- **Skipped (covered by curated/custom):** 0
- **Skipped (low value):** 0

### By Category

| Category | Count |
| :--- | ---: |
| `agentic-frameworks/` | 2 |
| `web/` | 1 |
| `endpoint/` | 2 |

### By Severity & Coverage

| Severity | Count | Coverage Status | Count |
| :--- | ---: | :--- | ---: |
| Critical | 4 | gap | 2 |
| Medium | 1 | partial | 3 |

## Active Rules

| Rule | Category | Severity | Technique | Coverage | Format | Validated | Source |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| [`artex_fake_edge_update_scheduled_task`](agentic-frameworks/artex_fake_edge_update_scheduled_task.yaral) | `agentic-frameworks` | Critical | T1053.005 | partial | sigma | true | ThreatDefence/agentic-attack-detections |
| [`artex_jsp_webshell_file_creation`](agentic-frameworks/artex_jsp_webshell_file_creation.yaral) | `agentic-frameworks` | Critical | T1505.003 | partial | sigma | true | ThreatDefence/agentic-attack-detections |
| [`windows_cve_2025_24054_library_ms_motw`](endpoint/windows_cve_2025_24054_library_ms_motw.yaral) | `endpoint` | Medium | T1187 | gap | cql_markdown | true | mguideit/CrowdStrike-CQL-Hunting-Leads |
| [`windows_redsun_tieringengineservice_staging`](endpoint/windows_redsun_tieringengineservice_staging.yaral) | `endpoint` | Critical | T1036.005 | gap | sigma | true | SigmaHQ/sigma |
| [`wordpress_wp2shell_plugin_access`](web/wordpress_wp2shell_plugin_access.yaral) | `web` | Critical | T1505.003 | partial | sigma | true | SigmaHQ/sigma |

## Hunt Lead / Lab Rules (`hunt_leads/`)

| Rule | Hunt Lead | Severity | Technique | Coverage | Validated |
| :--- | :--- | :--- | :--- | :--- | :--- |
| [`artex_cli_api_recon_and_sqli_fuzzing`](hunt_leads/artex/rules/artex_cli_api_recon_and_sqli_fuzzing.yaral) | [`artex`](hunt_leads/artex/README.md) | Medium | T1595.002, T1190 | gap | true |
| [`artex_cloud_armor_multi_vector_waf_burst`](hunt_leads/artex/rules/artex_cloud_armor_multi_vector_waf_burst.yaral) | [`artex`](hunt_leads/artex/README.md) | High | T1190, T1595.002 | gap | true |
| [`artex_http_intent_id_and_xss_marker_probe`](hunt_leads/artex/rules/artex_http_intent_id_and_xss_marker_probe.yaral) | [`artex`](hunt_leads/artex/README.md) | High | T1190, T1059.007 | partial | true |
