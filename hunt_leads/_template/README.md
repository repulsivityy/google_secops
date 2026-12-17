# Hunt Lead: <Tool / Campaign Name>

- **Date:** YYYY-MM-DD
- **Lab Environment:** <generic OS / tooling — no real project IDs, hostnames, or IPs>
- **Target / Tool:** <name + version/commit>
- **Telemetry Verified:** `<e.g., WINEVTLOG, WINDOWS_SYSMON, LINUX_AUDITD, NGINX>`

## Detection Matrix

| Phase | MITRE | Evidence (Summary) | Coverage | Rule | Remarks |
| :--- | :--- | :--- | :--- | :--- | :--- |
| Recon | `T1595` | <redacted summary of probe/event on `<LAB_HOST>`> | Curated / Custom / Gap / Blind spot | `<curated displayName>` or [rule](./rules/rule_name.yaral) | <tuning, FP, or enablement note> |
| Exploit | `T1190` | | | | |
| Persistence | `T1053` | | | | |
| Post-Exploit | `T1059` | | | | |
| Exfil / Impact | `T1041` | | | | |

## Notes & Telemetry Gaps

- **Missing log sources / parser gaps:** <e.g., no Sysmon EID 15, TLS not decrypted>
- **False positives observed:** <list exclusions/reference lists needed before promotion>
- **Evasion ideas tested:** <what bypassed the rule>
