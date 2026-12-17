# Hunt Lead: <Tool / Campaign Name>

- **Scope:** <high-level attack surface / layer, e.g., web HTTP layer or endpoint process execution — omit specific lab/LB/WAF configuration details>
- **Target Telemetry:** `<generic UDM log categories, e.g., Web Server / WAF HTTP, EDR PROCESS_LAUNCH>`

## Detection Matrix

| Phase | MITRE | Log Sources | Behavior Summary | Coverage | Rule | Remarks |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| Recon | `T1595` | | <generic sanitized behavior summary> | Curated / Custom / Gap / Blind spot | `<curated displayName>` or [rule](./rules/rule_name.yaral) | <tuning, FP, or enablement note> |
| Exploit | `T1190` | | | | | |
| Persistence | `T1053` | | | | | |
| Post-Exploit | `T1059` | | | | | |
| Exfil / Impact | `T1041` | | | | | |

## Parser & Tuning Notes

- **Telemetry normalization:** <UDM event_type / field quirks handled vendor-neutrally>
- **False positives & tuning:** <recommended exclusions, Reference Lists, or optional `log_type` scoping>
- **Evasion considerations:** <known bypasses and complementary rules>
