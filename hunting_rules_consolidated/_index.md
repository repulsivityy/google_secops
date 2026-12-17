# Hunting Rules Index

_Auto-generated on 2026-12-17T13:46:47Z by `scripts/sync_sources.py reindex`._

## Summary

- **Active synced hunting rules:** 41
- **Hunt lead / lab rules:** 3
- **Staged rules (needs review):** 5
- **Skipped (covered by curated/custom):** 4
- **Skipped (low value):** 0

### By Category

| Category | Count |
| :--- | ---: |
| `agentic-frameworks/` | 17 |
| `identity/` | 4 |
| `network/` | 1 |
| `web/` | 2 |
| `lolbins/` | 2 |
| `endpoint/` | 15 |

### By Severity & Coverage

| Severity | Count | Coverage Status | Count |
| :--- | ---: | :--- | ---: |
| Critical | 6 | gap | 23 |
| High | 27 | partial | 18 |
| Medium | 8 |  |  |

## Active Rules

| Rule | Category | Severity | Technique | Coverage | Format | Validated | Source |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| [`agentic_bug_hunter_oob_dns_marker`](agentic-frameworks/agentic_bug_hunter_oob_dns_marker.yaral) | `agentic-frameworks` | High | T1071.004, T1190 | partial | sigma | true | ThreatDefence/agentic-attack-detections |
| [`agentic_bug_hunter_password_spray`](agentic-frameworks/agentic_bug_hunter_password_spray.yaral) | `agentic-frameworks` | High | T1110.003 | gap | sigma | true | ThreatDefence/agentic-attack-detections |
| [`apex_agent_command_markers`](agentic-frameworks/apex_agent_command_markers.yaral) | `agentic-frameworks` | High | T1059.004, T1595.002 | gap | sigma | true | ThreatDefence/agentic-attack-detections |
| [`apex_web_user_agents`](agentic-frameworks/apex_web_user_agents.yaral) | `agentic-frameworks` | High | T1595.002 | gap | sigma | true | ThreatDefence/agentic-attack-detections |
| [`ares_linux_impacket_addcomputer_machine_account`](agentic-frameworks/ares_linux_impacket_addcomputer_machine_account.yaral) | `agentic-frameworks` | High | T1136.002 | gap | sigma | true | ThreatDefence/agentic-attack-detections |
| [`ares_linux_kerberos_ticket_helpers`](agentic-frameworks/ares_linux_kerberos_ticket_helpers.yaral) | `agentic-frameworks` | High | T1550.003, T1558.001 | partial | sigma | true | ThreatDefence/agentic-attack-detections |
| [`ares_linux_shadow_credentials_artifacts`](agentic-frameworks/ares_linux_shadow_credentials_artifacts.yaral) | `agentic-frameworks` | High | T1649 | partial | sigma | true | ThreatDefence/agentic-attack-detections |
| [`ares_windows_mssql_xp_cmdshell_hive_dump`](agentic-frameworks/ares_windows_mssql_xp_cmdshell_hive_dump.yaral) | `agentic-frameworks` | High | T1003.002, T1059.001, T1505.001 | partial | sigma | true | ThreatDefence/agentic-attack-detections |
| [`aria_x_web_user_agent`](agentic-frameworks/aria_x_web_user_agent.yaral) | `agentic-frameworks` | High | T1190, T1595.002 | gap | sigma | true | ThreatDefence/agentic-attack-detections |
| [`artemis_codex_subagent_execution`](agentic-frameworks/artemis_codex_subagent_execution.yaral) | `agentic-frameworks` | High | T1059 | gap | sigma | true | ThreatDefence/agentic-attack-detections |
| [`artex_fake_edge_update_scheduled_task`](agentic-frameworks/artex_fake_edge_update_scheduled_task.yaral) | `agentic-frameworks` | Critical | T1053.005 | partial | sigma | true | ThreatDefence/agentic-attack-detections |
| [`artex_jsp_webshell_file_creation`](agentic-frameworks/artex_jsp_webshell_file_creation.yaral) | `agentic-frameworks` | Critical | T1505.003 | partial | sigma | true | ThreatDefence/agentic-attack-detections |
| [`aws_bedrock_logging_or_guardrail_removed`](agentic-frameworks/aws_bedrock_logging_or_guardrail_removed.yaral) | `agentic-frameworks` | High | T1685.002 | partial | sigma | true | ThreatDefence/agentic-attack-detections |
| [`aws_bedrock_model_access_enabled_by_key`](agentic-frameworks/aws_bedrock_model_access_enabled_by_key.yaral) | `agentic-frameworks` | High | T1098, T1496.004 | partial | sigma | true | ThreatDefence/agentic-attack-detections |
| [`aws_cloudtrail_artex_user_agent`](agentic-frameworks/aws_cloudtrail_artex_user_agent.yaral) | `agentic-frameworks` | High | T1580 | partial | sigma | true | ThreatDefence/agentic-attack-detections |
| [`aws_cognito_signup_artex_artifacts`](agentic-frameworks/aws_cognito_signup_artex_artifacts.yaral) | `agentic-frameworks` | High | T1078.004, T1136.003 | gap | sigma | true | ThreatDefence/agentic-attack-detections |
| [`container_registry_agent_write_test`](agentic-frameworks/container_registry_agent_write_test.yaral) | `agentic-frameworks` | High | T1190, T1525 | partial | sigma | true | ThreatDefence/agentic-attack-detections |
| [`linux_axios_npm_compromise_file_creation`](endpoint/linux_axios_npm_compromise_file_creation.yaral) | `endpoint` | High | T1105, T1195.002 | gap | sigma | true | SigmaHQ/sigma |
| [`linux_cve_2026_31431_authencesn_modprobe`](endpoint/linux_cve_2026_31431_authencesn_modprobe.yaral) | `endpoint` | High | T1068, T1547.006 | gap | sigma | true | SigmaHQ/sigma |
| [`macos_axios_npm_compromise_file_creation`](endpoint/macos_axios_npm_compromise_file_creation.yaral) | `endpoint` | High | T1105, T1195.002 | gap | sigma | true | SigmaHQ/sigma |
| [`windows_axios_npm_compromise_file_creation`](endpoint/windows_axios_npm_compromise_file_creation.yaral) | `endpoint` | High | T1195.002 | gap | sigma | true | SigmaHQ/sigma |
| [`windows_credential_dumping_tool_command_lines`](endpoint/windows_credential_dumping_tool_command_lines.yaral) | `endpoint` | High | T1003.001, T1003.002, T1003.006 | partial | cql_markdown | true | mguideit/CrowdStrike-CQL-Hunting-Leads |
| [`windows_cve_2025_24054_library_ms_motw`](endpoint/windows_cve_2025_24054_library_ms_motw.yaral) | `endpoint` | Medium | T1187 | gap | cql_markdown | true | mguideit/CrowdStrike-CQL-Hunting-Leads |
| [`windows_cve_2026_33829_snipping_tool_uri`](endpoint/windows_cve_2026_33829_snipping_tool_uri.yaral) | `endpoint` | High | T1187 | gap | sigma | true | SigmaHQ/sigma |
| [`windows_defender_redsun_eicar_remediation_failed`](endpoint/windows_defender_redsun_eicar_remediation_failed.yaral) | `endpoint` | Critical | T1036.005, T1055, T1685 | gap | sigma | true | SigmaHQ/sigma |
| [`windows_notepad_plusplus_gup_suspicious_dns`](endpoint/windows_notepad_plusplus_gup_suspicious_dns.yaral) | `endpoint` | Medium | T1071.004, T1195.002 | gap | cql_markdown | true | mguideit/CrowdStrike-CQL-Hunting-Leads |
| [`windows_process_memory_dump_via_system_utilities`](endpoint/windows_process_memory_dump_via_system_utilities.yaral) | `endpoint` | Medium | T1003.001 | partial | cql_markdown | true | mguideit/CrowdStrike-CQL-Hunting-Leads |
| [`windows_redsun_named_pipe_creation`](endpoint/windows_redsun_named_pipe_creation.yaral) | `endpoint` | Critical | T1055, T1685 | gap | sigma | true | SigmaHQ/sigma |
| [`windows_redsun_tieringengine_conhost_shell`](endpoint/windows_redsun_tieringengine_conhost_shell.yaral) | `endpoint` | High | T1036.005, T1134.002 | gap | sigma | true | SigmaHQ/sigma |
| [`windows_redsun_tieringengineservice_staging`](endpoint/windows_redsun_tieringengineservice_staging.yaral) | `endpoint` | Critical | T1036.005 | gap | sigma | true | SigmaHQ/sigma |
| [`windows_suspicious_credential_file_search`](endpoint/windows_suspicious_credential_file_search.yaral) | `endpoint` | Medium | T1552.001 | partial | cql_markdown | true | mguideit/CrowdStrike-CQL-Hunting-Leads |
| [`windows_velociraptor_cloudflared_vscode_tunnel_exec`](endpoint/windows_velociraptor_cloudflared_vscode_tunnel_exec.yaral) | `endpoint` | Medium | T1572, T1219 | partial | cql_markdown | true | mguideit/CrowdStrike-CQL-Hunting-Leads |
| [`windows_adcs_certighost_cdc_chase_request`](identity/windows_adcs_certighost_cdc_chase_request.yaral) | `identity` | High | T1649 | gap | sigma | true | SigmaHQ/sigma |
| [`windows_adcs_certighost_cert_issued_via_chase`](identity/windows_adcs_certighost_cert_issued_via_chase.yaral) | `identity` | High | T1649 | gap | sigma | true | SigmaHQ/sigma |
| [`windows_adcs_certighost_ghost_machine_account`](identity/windows_adcs_certighost_ghost_machine_account.yaral) | `identity` | High | T1136.002, T1649 | gap | sigma | true | SigmaHQ/sigma |
| [`windows_smb_network_logon_password_guessing`](identity/windows_smb_network_logon_password_guessing.yaral) | `identity` | Medium | T1110.003 | partial | cql_markdown | true | mguideit/CrowdStrike-CQL-Hunting-Leads |
| [`windows_bitsadmin_addfile_job_download`](lolbins/windows_bitsadmin_addfile_job_download.yaral) | `lolbins` | Medium | T1197, T1105 | partial | cql_markdown | true | mguideit/CrowdStrike-CQL-Hunting-Leads |
| [`windows_lolbins_external_dns_query`](lolbins/windows_lolbins_external_dns_query.yaral) | `lolbins` | Medium | T1071.004 | gap | cql_markdown | true | mguideit/CrowdStrike-CQL-Hunting-Leads |
| [`network_axios_npm_compromise_c2_dns_query`](network/network_axios_npm_compromise_c2_dns_query.yaral) | `network` | High | T1071.001, T1568 | gap | sigma | true | SigmaHQ/sigma |
| [`wordpress_cve_2026_63030_wp2shell_user_agent`](web/wordpress_cve_2026_63030_wp2shell_user_agent.yaral) | `web` | High | T1190 | partial | sigma | true | SigmaHQ/sigma |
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
| [`windows_cs_edr_bits_job_created_process_join`](_staging/unconvertible/windows_cs_edr_bits_job_created_process_join.yaral) | `unconvertible` | Medium | T1197 | partial | true |
| [`windows_cve_2026_41089_lsass_netlogon_crash`](_staging/unconvertible/windows_cve_2026_41089_lsass_netlogon_crash.yaral) | `unconvertible` | High | T1499 | gap | true |
| [`windows_decoy_file_access`](_staging/unconvertible/windows_decoy_file_access.yaral) | `unconvertible` | Medium | T1005 | gap | true |
| [`windows_rare_non_browser_quic_udp_443`](_staging/unconvertible/windows_rare_non_browser_quic_udp_443.yaral) | `unconvertible` | Medium | T1071.001 | gap | true |
