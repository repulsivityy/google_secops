# Hunt Lead: ARTEX Lab Emulation

- **Date:** 2026-12-17
- **Lab Environment:** <fill in generic lab OS / stack>
- **Target / Tool:** ARTEX (ScopeWeaver / Norma)
- **Telemetry Verified:** <fill in log types verified in SecOps>

## Detection Matrix

| Phase | MITRE | Evidence (Summary) | Coverage | Rule | Remarks |
| :--- | :--- | :--- | :--- | :--- | :--- |
| Recon | `T1595` | _Pending lab run_ | Curated (verify enabled) | `ttp_network_artex_http_toolmarks_and_probes` | Check whether curated rule triggers on HTTP probe |
| Exploit / Webshell | `T1505.003` | _Pending lab run_ | Partial → Custom | [artex_jsp_webshell_file_creation](../../agentic-frameworks/artex_jsp_webshell_file_creation.yaral) | Complements `ttp_linux_mysql_general_log_webshell_drop` |
| Persistence | `T1053.005` | _Pending lab run_ | Partial → Custom | [artex_fake_edge_update_scheduled_task](../../agentic-frameworks/artex_fake_edge_update_scheduled_task.yaral) | Complements `ttp_windows_persistence_schtasks_guid_name` |
| Post-Exploit | `T1059` | _Pending lab run_ | — | — | Add `./rules/<name>.yaral` for any new lab-only gap |

## Notes & Telemetry Gaps

- _Update after running ARTEX against the lab environment._
