# Google SecOps Hunting Rules Pipeline

Curated, vendor-neutral **YARA-L 2.0** hunting rules synced incrementally from external detection repositories (and optional ad-hoc threat reports), deduplicated against Google SecOps Curated Detections and existing custom rules, and syntax-validated before commit.

> **Not auto-deployed.** The CI deployment workflow (`.github/workflows/Update Remote Content.yml`) reads only `detection-as-code/rules/` + `detection-as-code/rule_config.yaml`. Rules here stay out of SecOps until you explicitly promote them.

## Layout

- `sources.yaml` — Declarative registry of upstream repos, globs, filters, sync modes (`backlog` vs. `delta_only`), precedence, and caps.
- `state.json` — Last synced commit SHAs, seen Sigma UUIDs, and per-rule review decisions (`imported`, `staged`, `skipped_covered`, `skipped_low_value`), plus `upstream_sha256` and `generated_sha256` so manually tuned rules are never overwritten.
- `baseline_state.json` — Compact initial-seed file hashes for `delta_only` sources (keeps `state.json` easy to review in diffs).
- `_index.md` — Auto-generated matrix of imported rules by category, severity, MITRE ATT&CK technique, coverage status, and source.
- `_runs/YYYY-MM-DD.md` — Per-run agentic detection engineering review brief (counts, deduplication verdicts, analyst notes, tuning/enabling recommendations).
- `hunt_leads/` — Empirical lab emulations & purple-team reports (`<slug>/README.md` detection matrix, co-located `./rules/`, and optional sanitized `./samples/`).
- `_staging/` — Rules needing manual attention:
  - `failed-validation/` — Failed YARA-L validation after retries.
  - `unverified/` — Could not validate or verify coverage (e.g., expired ADC).
  - `conflicts/` — Upstream updated a rule whose local `.yaral` was manually modified.
  - `unconvertible/` — Hunts relying on unsupported platform constructs (e.g., custom lookup tables/canaries).
- Category folders (deterministic first-match precedence):
  `agentic-frameworks/` → `identity/` → `cloud/` → `network/` → `web/` → `lolbins/` → `endpoint/`

## Promoting a Rule to `detection-as-code/`

Every imported rule obeys `detection-as-code/content_manager/rules.py` invariants:
- Filename stem exactly matches `rule <name>` (`snake_case`, `[A-Za-z0-9_]+`, globally unique case-insensitively across all subfolders).
- Title Case `severity` (`Low`, `Medium`, `High`, `Critical`).

To promote:

```bash
cp hunting_rules/<category>/<rule_name>.yaral detection-as-code/rules/
```

Then add a matching entry in `detection-as-code/rule_config.yaml`:

```yaml
<rule_name>:
  alerting: false
  enabled: true
```

## Security & Hygiene Boundaries

- **No tenant IDs, project IDs, or secrets** are stored in this repo. Runtime tenant parameters are read from `~/.gemini/config/rules/secops_tenant.md`.
- **No Google Curated Detection YARA-L source text** is stored in this repo. Only public-facing `displayName`s and brief coverage/gap rationales are recorded.
- **Upstream repos are cached outside Git** under `~/.cache/secops-hunting-pipeline/` (`0700`/`0600`) and treated strictly as untrusted data (no scripts are executed).
- **No auto-push.** Automated runs commit locally to the rolling branch `auto/hunting-rules-sync`.

## Upstream Licenses & Attribution

Every generated `.yaral` file preserves upstream author, repo, file path, commit SHA, rule ID, and license in its `meta:` block:
- `ThreatDefence/agentic-attack-detections` — MIT License (ThreatDefence Pty Ltd and contributors)
- `SigmaHQ/sigma` — Detection Rule License (DRL) 1.1 (SigmaHQ contributors)
- `mguideit/CrowdStrike-CQL-Hunting-Leads` — MIT License (Muhammad Hassoub)
