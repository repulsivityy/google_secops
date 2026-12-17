# Hunt Leads (Lab Emulations & Purple-Team Reports)

This folder tracks empirical lab tests against Google SecOps — documenting each kill-chain phase, sanitized evidence summaries, coverage verdicts, and links to both custom lab-authored rules (`./rules/`) and synced upstream rules (`../../hunting_rules_consolidated/<category>/`).

## Starting a New Hunt Lead

1. Copy `_template/` to a lowercase folder named after the tool or campaign (e.g., `artex/` or `2026-12-juiceshop/`).
2. Rename `rules/rule_name.yaral.tmpl` to `<rule_name>.yaral` when authoring a new rule (stem **must** match `rule <name>`, lower `snake_case`, globally unique across `detection-as-code/rules/`, `hunting_rules_consolidated/`, and `hunt_leads/`).
3. Fill out `README.md` using the detection matrix.
4. Run `python3 hunting_rules_consolidated/scripts/sync_sources.py check-hygiene` and `reindex` before committing.

## Sanitization Checklist (Before Committing)

- Never paste tenant IDs, project IDs, `projects/.../instances/...` paths, or raw `ur_<uuid>` curated rule IDs (use `displayName`s only).
- Never copy Google Curated Detection YARA-L source text into this repo.
- Never commit raw `.evtx`, `.pcap`, `.pcapng`, `.raw`, or unredacted JSON logs.
- Replace real hostnames, usernames, and internal IPs with placeholders (`<LAB_HOST>`, `<USER>`, `192.0.2.x`, `example.invalid`).
- Always set `author = "GTI GSA"` in custom/lab rule `meta:` blocks (never use personal names or LDAP usernames).

## Git Workflow Note

The daily automation checks `git status --porcelain` across the repo before switching to `auto/hunting-rules-sync`. Commit WIP lab edits to your own branch (e.g., `lab/<slug>`) or work in a separate `git worktree` so unfinished edits do not pause overnight syncs.

## Hunt Leads

| Hunt Lead | Target / Tool | Status |
| :--- | :--- | :--- |
| [artex](artex/README.md) | ARTEX agentic framework (vs. OWASP Juice Shop) | Active (3 lab rules validated) |
