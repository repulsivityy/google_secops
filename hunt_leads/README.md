# Hunt Leads (Empirical Emulations & Purple-Team Reports)

This folder tracks threat-emulation hunts tested against Google SecOps — documenting kill-chain phases, sanitized behavioral summaries, coverage verdicts, and links to both custom vendor-neutral rules (`./rules/`) and synced upstream rules (`../hunting_rules_consolidated/<category>/`).

## Design & Methodology

- **Vendor-neutral by default:** Rules under `hunt_leads/` target standard UDM fields and event types so they work across common web servers, reverse proxies, WAFs, load balancers, and EDRs. Optional `metadata.log_type` filters (e.g., `GCP_LOADBALANCING`, `APACHE`, `NGINX`, `CLOUDFLARE_WAF`, `AWS_WAF`) are included as commented-out lines inside each rule for environment-specific scoping.
- **Validation:** Rules are compiled against Google SecOps (`validate_rule`) and tested against representative telemetry prior to marking `validated = "true"`.
- **Clean metadata:** Rule `meta:` blocks intentionally omit lab-specific fields (`lab_env`, `source_format`, `test_method`, `tested_date`, `test_result`) to keep published detections portable and avoid leaking environment or infrastructure configuration details.

## Starting a New Hunt Lead

1. Copy `_template/` to a lowercase folder named after the tool or campaign (e.g., `artex/`).
2. Rename `rules/rule_name.yaral.tmpl` to `<rule_name>.yaral` when authoring a new rule (stem **must** match `rule <name>`, lower `snake_case`, globally unique across `detection-as-code/rules/`, `hunting_rules_consolidated/`, and `hunt_leads/`).
3. Fill out `README.md` using the detection matrix.
4. Run `python3 hunting_rules_consolidated/scripts/sync_sources.py check-hygiene` and `reindex` before committing.

## Sanitization & OPSEC Checklist (Before Committing)

- Never paste tenant IDs, project IDs, `projects/.../instances/...` paths, or raw `ur_<uuid>` curated rule IDs (use `displayName`s only).
- Never copy Google Curated Detection YARA-L source text into this repo.
- Never commit raw `.evtx`, `.pcap`, `.pcapng`, `.raw`, or unredacted JSON logs.
- Never expose personal names/LDAP usernames, real hostnames, internal IPs, or specific lab/load-balancer/WAF configuration details (`lab_env`, policy names, preview vs. enforced settings, target app specifics).
- Always set `author = "GTI GSA"` in custom rule `meta:` blocks.

## Git Workflow Note

The daily automation checks `git status --porcelain` across the repo before switching to `auto/hunting-rules-sync`. Commit WIP edits to your own branch (e.g., `lab/<slug>`) or work in a separate `git worktree` so unfinished edits do not pause overnight syncs.

## Hunt Leads

| Hunt Lead | Target / Tool | Status |
| :--- | :--- | :--- |
| [artex](artex/README.md) | ARTEX agentic web attack emulation | Active (3 generic HTTP/WAF rules validated) |
