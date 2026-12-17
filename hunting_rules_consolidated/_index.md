# Hunting Rules Index

_Auto-generated on 2026-12-17T17:20:19Z by `scripts/sync_sources.py reindex`._

## Summary

- **Active synced hunting rules:** 32
- **Hunt lead / lab rules:** 3
- **Staged rules (needs review):** 4
- **Skipped (covered by curated/custom):** 29
- **Skipped (low value):** 0

### By Category

| Category | Count |
| :--- | ---: |
| `agentic-frameworks/` | 11 |
| `identity/` | 3 |
| `network/` | 1 |
| `lolbins/` | 1 |
| `endpoint/` | 16 |

### By Severity & Coverage

| Severity | Count | Coverage Status | Count |
| :--- | ---: | :--- | ---: |
| Critical | 3 | gap | 32 |
| High | 26 |  |  |
| Medium | 3 |  |  |

## Active Rules

| Rule | Category | Severity | Technique | Coverage | Validated | Source |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| [`agentic_bug_hunter_password_spray`](agentic-frameworks/agentic_bug_hunter_password_spray.yaral) | `agentic-frameworks` | High | T1110.003 | gap | true | ThreatDefence/agentic-attack-detections |
| [`apex_agent_command_markers`](agentic-frameworks/apex_agent_command_markers.yaral) | `agentic-frameworks` | High | T1059.004, T1595.002 | gap | true | ThreatDefence/agentic-attack-detections |
| [`apex_web_user_agents`](agentic-frameworks/apex_web_user_agents.yaral) | `agentic-frameworks` | High | T1595.002 | gap | true | ThreatDefence/agentic-attack-detections |
| [`ares_linux_impacket_addcomputer_machine_account`](agentic-frameworks/ares_linux_impacket_addcomputer_machine_account.yaral) | `agentic-frameworks` | High | T1136.002 | gap | true | ThreatDefence/agentic-attack-detections |
| [`aria_x_web_user_agent`](agentic-frameworks/aria_x_web_user_agent.yaral) | `agentic-frameworks` | High | T1190, T1595.002 | gap | true | ThreatDefence/agentic-attack-detections |
| [`artemis_codex_subagent_execution`](agentic-frameworks/artemis_codex_subagent_execution.yaral) | `agentic-frameworks` | High | T1059 | gap | true | ThreatDefence/agentic-attack-detections |
| [`artex_infrastructure_c2_dns_query`](agentic-frameworks/artex_infrastructure_c2_dns_query.yaral) | `agentic-frameworks` | High | T1071.001 | gap | true | ThreatDefence/agentic-attack-detections |
| [`artex_toolkit_payload_hosts_dns_query`](agentic-frameworks/artex_toolkit_payload_hosts_dns_query.yaral) | `agentic-frameworks` | High | T1105 | gap | true | ThreatDefence/agentic-attack-detections |
| [`aws_cognito_signup_artex_artifacts`](agentic-frameworks/aws_cognito_signup_artex_artifacts.yaral) | `agentic-frameworks` | High | T1078.004, T1136.003 | gap | true | ThreatDefence/agentic-attack-detections |
| [`azure_entra_artex_user_agent`](agentic-frameworks/azure_entra_artex_user_agent.yaral) | `agentic-frameworks` | High | T1078.004, T1110.003 | gap | true | ThreatDefence/agentic-attack-detections |
| [`okta_artex_user_agent`](agentic-frameworks/okta_artex_user_agent.yaral) | `agentic-frameworks` | High | T1078.004 | gap | true | ThreatDefence/agentic-attack-detections |
| [`linux_axios_npm_compromise_file_creation`](endpoint/linux_axios_npm_compromise_file_creation.yaral) | `endpoint` | High | T1105, T1195.002 | gap | true | SigmaHQ/sigma |
| [`linux_axios_npm_compromise_process_exec`](endpoint/linux_axios_npm_compromise_process_exec.yaral) | `endpoint` | High | T1059.004, T1059.006, T1105, T1195.002 | gap | true | SigmaHQ/sigma |
| [`linux_cve_2026_31431_authencesn_modprobe`](endpoint/linux_cve_2026_31431_authencesn_modprobe.yaral) | `endpoint` | High | T1068, T1547.006 | gap | true | SigmaHQ/sigma |
| [`linux_tanstack_supply_chain_exec`](endpoint/linux_tanstack_supply_chain_exec.yaral) | `endpoint` | High | T1059.006, T1059.007, T1204.002 | gap | true | SigmaHQ/sigma |
| [`macos_axios_npm_compromise_file_creation`](endpoint/macos_axios_npm_compromise_file_creation.yaral) | `endpoint` | High | T1105, T1195.002 | gap | true | SigmaHQ/sigma |
| [`macos_axios_npm_compromise_process_exec`](endpoint/macos_axios_npm_compromise_process_exec.yaral) | `endpoint` | High | T1059.002, T1059.004, T1105, T1195.002 | gap | true | SigmaHQ/sigma |
| [`windows_axios_npm_compromise_file_creation`](endpoint/windows_axios_npm_compromise_file_creation.yaral) | `endpoint` | High | T1195.002 | gap | true | SigmaHQ/sigma |
| [`windows_axios_npm_compromise_process_exec`](endpoint/windows_axios_npm_compromise_process_exec.yaral) | `endpoint` | High | T1059.003, T1059.005, T1105, T1195.002 | gap | true | SigmaHQ/sigma |
| [`windows_cve_2025_24054_library_ms_motw`](endpoint/windows_cve_2025_24054_library_ms_motw.yaral) | `endpoint` | Medium | T1187 | gap | true | mguideit/CrowdStrike-CQL-Hunting-Leads |
| [`windows_cve_2026_33829_snipping_tool_uri`](endpoint/windows_cve_2026_33829_snipping_tool_uri.yaral) | `endpoint` | High | T1187 | gap | true | SigmaHQ/sigma |
| [`windows_defender_redsun_eicar_remediation_failed`](endpoint/windows_defender_redsun_eicar_remediation_failed.yaral) | `endpoint` | Critical | T1036.005, T1055, T1685 | gap | true | SigmaHQ/sigma |
| [`windows_lynx_ransomware_cli_execution`](endpoint/windows_lynx_ransomware_cli_execution.yaral) | `endpoint` | High | T1486 | gap | true | SigmaHQ/sigma |
| [`windows_notepad_plusplus_gup_suspicious_dns`](endpoint/windows_notepad_plusplus_gup_suspicious_dns.yaral) | `endpoint` | Medium | T1071.004, T1195.002 | gap | true | mguideit/CrowdStrike-CQL-Hunting-Leads |
| [`windows_redsun_named_pipe_creation`](endpoint/windows_redsun_named_pipe_creation.yaral) | `endpoint` | Critical | T1055, T1685 | gap | true | SigmaHQ/sigma |
| [`windows_redsun_tieringengine_conhost_shell`](endpoint/windows_redsun_tieringengine_conhost_shell.yaral) | `endpoint` | High | T1036.005, T1134.002 | gap | true | SigmaHQ/sigma |
| [`windows_redsun_tieringengineservice_staging`](endpoint/windows_redsun_tieringengineservice_staging.yaral) | `endpoint` | Critical | T1036.005 | gap | true | SigmaHQ/sigma |
| [`windows_adcs_certighost_cdc_chase_request`](identity/windows_adcs_certighost_cdc_chase_request.yaral) | `identity` | High | T1649 | gap | true | SigmaHQ/sigma |
| [`windows_adcs_certighost_cert_issued_via_chase`](identity/windows_adcs_certighost_cert_issued_via_chase.yaral) | `identity` | High | T1649 | gap | true | SigmaHQ/sigma |
| [`windows_adcs_certighost_ghost_machine_account`](identity/windows_adcs_certighost_ghost_machine_account.yaral) | `identity` | High | T1136.002, T1649 | gap | true | SigmaHQ/sigma |
| [`windows_lolbins_external_dns_query`](lolbins/windows_lolbins_external_dns_query.yaral) | `lolbins` | Medium | T1071.004 | gap | true | mguideit/CrowdStrike-CQL-Hunting-Leads |
| [`network_axios_npm_compromise_c2_dns_query`](network/network_axios_npm_compromise_c2_dns_query.yaral) | `network` | High | T1071.001, T1568 | gap | true | SigmaHQ/sigma |

## Hunt Lead / Lab Rules (`../hunt_leads/`)

| Rule | Hunt Lead | Severity | Technique | Coverage | Validated |
| :--- | :--- | :--- | :--- | :--- | :--- |
| [`artex_cli_api_recon_and_sqli_fuzzing`](../hunt_leads/artex/rules/artex_cli_api_recon_and_sqli_fuzzing.yaral) | [`artex`](../hunt_leads/artex/README.md) | Medium | T1595.002, T1190 | gap | true |
| [`artex_http_intent_id_and_xss_marker_probe`](../hunt_leads/artex/rules/artex_http_intent_id_and_xss_marker_probe.yaral) | [`artex`](../hunt_leads/artex/README.md) | High | T1190, T1059.007 | partial | true |
| [`artex_multi_vector_waf_burst`](../hunt_leads/artex/rules/artex_multi_vector_waf_burst.yaral) | [`artex`](../hunt_leads/artex/README.md) | High | T1190, T1595.002 | gap | true |

## Staged Rules (`_staging/`)

| Rule | Bucket | Severity | Technique | Coverage | Validated |
| :--- | :--- | :--- | :--- | :--- | :--- |
| [`linux_auditd_cve_2026_31431_af_alg_socket`](_staging/unconvertible/linux_auditd_cve_2026_31431_af_alg_socket.yaral) | `unconvertible` | High | T1068 | gap | true |
| [`windows_cve_2026_41089_lsass_netlogon_crash`](_staging/unconvertible/windows_cve_2026_41089_lsass_netlogon_crash.yaral) | `unconvertible` | High | T1499 | gap | true |
| [`windows_decoy_file_access`](_staging/unconvertible/windows_decoy_file_access.yaral) | `unconvertible` | Medium | T1005 | gap | true |
| [`windows_rare_non_browser_quic_udp_443`](_staging/unconvertible/windows_rare_non_browser_quic_udp_443.yaral) | `unconvertible` | Medium | T1071.001 | gap | true |
