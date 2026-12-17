# Hunting Rules Index

_Auto-generated on 2026-12-17T13:23:34Z by `scripts/sync_sources.py reindex`._

## Summary

- **Active synced hunting rules:** 16
- **Hunt lead / lab rules:** 3
- **Staged rules (needs review):** 3
- **Skipped (covered by curated/custom):** 1
- **Skipped (low value):** 0

### By Category

| Category | Count |
| :--- | ---: |
| `agentic-frameworks/` | 7 |
| `web/` | 1 |
| `lolbins/` | 1 |
| `endpoint/` | 7 |

### By Severity & Coverage

| Severity | Count | Coverage Status | Count |
| :--- | ---: | :--- | ---: |
| Critical | 6 | gap | 9 |
| High | 7 | partial | 7 |
| Medium | 3 |  |  |

## Active Rules

| Rule | Category | Severity | Technique | Coverage | Format | Validated | Source |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| [`agentic_bug_hunter_oob_dns_marker`](agentic-frameworks/agentic_bug_hunter_oob_dns_marker.yaral) | `agentic-frameworks` | High | T1071.004, T1190 | partial | sigma | true | ThreatDefence/agentic-attack-detections |
| [`agentic_bug_hunter_password_spray`](agentic-frameworks/agentic_bug_hunter_password_spray.yaral) | `agentic-frameworks` | High | T1110.003 | gap | sigma | true | ThreatDefence/agentic-attack-detections |
| [`artex_fake_edge_update_scheduled_task`](agentic-frameworks/artex_fake_edge_update_scheduled_task.yaral) | `agentic-frameworks` | Critical | T1053.005 | partial | sigma | true | ThreatDefence/agentic-attack-detections |
| [`artex_jsp_webshell_file_creation`](agentic-frameworks/artex_jsp_webshell_file_creation.yaral) | `agentic-frameworks` | Critical | T1505.003 | partial | sigma | true | ThreatDefence/agentic-attack-detections |
| [`aws_bedrock_logging_or_guardrail_removed`](agentic-frameworks/aws_bedrock_logging_or_guardrail_removed.yaral) | `agentic-frameworks` | High | T1685.002 | partial | sigma | true | ThreatDefence/agentic-attack-detections |
| [`aws_bedrock_model_access_enabled_by_key`](agentic-frameworks/aws_bedrock_model_access_enabled_by_key.yaral) | `agentic-frameworks` | High | T1098, T1496.004 | partial | sigma | true | ThreatDefence/agentic-attack-detections |
| [`container_registry_agent_write_test`](agentic-frameworks/container_registry_agent_write_test.yaral) | `agentic-frameworks` | High | T1190, T1525 | partial | sigma | true | ThreatDefence/agentic-attack-detections |
| [`linux_cve_2026_31431_authencesn_modprobe`](endpoint/linux_cve_2026_31431_authencesn_modprobe.yaral) | `endpoint` | High | T1068, T1547.006 | gap | sigma | true | SigmaHQ/sigma |
| [`windows_cve_2025_24054_library_ms_motw`](endpoint/windows_cve_2025_24054_library_ms_motw.yaral) | `endpoint` | Medium | T1187 | gap | cql_markdown | true | mguideit/CrowdStrike-CQL-Hunting-Leads |
| [`windows_cve_2026_33829_snipping_tool_uri`](endpoint/windows_cve_2026_33829_snipping_tool_uri.yaral) | `endpoint` | High | T1187 | gap | sigma | true | SigmaHQ/sigma |
| [`windows_defender_redsun_eicar_remediation_failed`](endpoint/windows_defender_redsun_eicar_remediation_failed.yaral) | `endpoint` | Critical | T1036.005, T1055, T1685 | gap | sigma | true | SigmaHQ/sigma |
| [`windows_notepad_plusplus_gup_suspicious_dns`](endpoint/windows_notepad_plusplus_gup_suspicious_dns.yaral) | `endpoint` | Medium | T1071.004, T1195.002 | gap | cql_markdown | true | mguideit/CrowdStrike-CQL-Hunting-Leads |
| [`windows_redsun_named_pipe_creation`](endpoint/windows_redsun_named_pipe_creation.yaral) | `endpoint` | Critical | T1055, T1685 | gap | sigma | true | SigmaHQ/sigma |
| [`windows_redsun_tieringengineservice_staging`](endpoint/windows_redsun_tieringengineservice_staging.yaral) | `endpoint` | Critical | T1036.005 | gap | sigma | true | SigmaHQ/sigma |
| [`windows_lolbins_external_dns_query`](lolbins/windows_lolbins_external_dns_query.yaral) | `lolbins` | Medium | T1071.004 | gap | cql_markdown | true | mguideit/CrowdStrike-CQL-Hunting-Leads |
| [`wordpress_wp2shell_plugin_access`](web/wordpress_wp2shell_plugin_access.yaral) | `web` | Critical | T1505.003 | partial | sigma | true | SigmaHQ/sigma |

## Hunt Lead / Lab Rules (`../hunt_leads/`)

| Rule | Hunt Lead | Severity | Technique | Coverage | Validated |
| :--- | :--- | :--- | :--- | :--- | :--- |
| [`artex_cli_api_recon_and_sqli_fuzzing`](../hunt_leads/artex/rules/artex_cli_api_recon_and_sqli_fuzzing.yaral) | [`artex`](../hunt_leads/artex/README.md) | Medium | T1595.002, T1190 | gap | true |
| [`artex_cloud_armor_multi_vector_waf_burst`](../hunt_leads/artex/rules/artex_cloud_armor_multi_vector_waf_burst.yaral) | [`artex`](../hunt_leads/artex/README.md) | High | T1190, T1595.002 | gap | true |
| [`artex_http_intent_id_and_xss_marker_probe`](../hunt_leads/artex/rules/artex_http_intent_id_and_xss_marker_probe.yaral) | [`artex`](../hunt_leads/artex/README.md) | High | T1190, T1059.007 | partial | true |

## Staged Rules (`_staging/`)

| Rule | Bucket | Severity | Technique | Coverage | Validated |
| :--- | :--- | :--- | :--- | :--- | :--- |
| [`linux_auditd_cve_2026_31431_af_alg_socket`](_staging/unconvertible/linux_auditd_cve_2026_31431_af_alg_socket.yaral) | `unconvertible` | High | T1068 | gap | true |
| [`windows_decoy_file_access`](_staging/unconvertible/windows_decoy_file_access.yaral) | `unconvertible` | Medium | T1005 | gap | true |
| [`windows_rare_non_browser_quic_udp_443`](_staging/unconvertible/windows_rare_non_browser_quic_udp_443.yaral) | `unconvertible` | Medium | T1071.001 | gap | true |
