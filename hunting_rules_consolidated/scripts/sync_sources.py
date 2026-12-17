#!/usr/bin/env python3
"""Deterministic sync, delta computation, state tracking, indexing, and hygiene
checks for the Google SecOps hunting rules pipeline.

All upstream repositories are shallow-cloned/fetched outside this Git repo into
~/.cache/secops-hunting-pipeline/repos/ with git hooks disabled and are treated
strictly as untrusted passive data.
"""

from __future__ import annotations

import argparse
import collections
import datetime as dt
import fnmatch
import getpass
import hashlib
import json
import os
import pathlib
import re
import subprocess
import sys
import tempfile
from typing import Any

import yaml

SCRIPT_DIR = pathlib.Path(__file__).resolve().parent
HUNTING_DIR = SCRIPT_DIR.parent
REPO_ROOT = HUNTING_DIR.parent
HUNT_LEADS_DIR = REPO_ROOT / "hunt_leads"
SOURCES_FILE = HUNTING_DIR / "sources.yaml"
STATE_FILE = HUNTING_DIR / "state.json"
BASELINE_FILE = HUNTING_DIR / "baseline_state.json"
INDEX_FILE = HUNTING_DIR / "_index.md"

TACTIC_RE = re.compile(r"\b(ta\d{4})\b", re.IGNORECASE)
TECHNIQUE_RE = re.compile(r"\b(t\d{4}(?:\.\d{3})?)\b", re.IGNORECASE)
TOKEN_SPLIT_RE = re.compile(r"[^a-z0-9]+")
RULE_NAME_RE = re.compile(r"\brule\s+([A-Za-z_][A-Za-z0-9_]*)\s*\{")
META_KV_RE = re.compile(r'^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*"([^"]*)"', re.MULTILINE)
VALID_RULE_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")

# Conservative indirect prompt-injection indicators (flags for manual review).
PROMPT_INJECTION_PATTERNS = [
    re.compile(r"ignore\s+(?:all\s+|previous\s+|prior\s+)+instructions", re.IGNORECASE),
    re.compile(r"disregard\s+(?:all\s+|previous\s+|prior\s+)+instructions", re.IGNORECASE),
    re.compile(r"forget\s+(?:all\s+|previous\s+|prior\s+)+instructions", re.IGNORECASE),
    re.compile(r"\byou\s+are\s+now\s+(?:a|an|in)\b", re.IGNORECASE),
    re.compile(r"\bsystem\s+prompt\b", re.IGNORECASE),
    re.compile(r"reveal\s+(?:your\s+)?(?:system|initial)\s+(?:prompt|instructions)", re.IGNORECASE),
    re.compile(r"</?untrusted_rule_data>", re.IGNORECASE),
]

STOPWORDS = frozenset({
    "a", "an", "and", "as", "at", "by", "for", "from", "in", "into", "is",
    "of", "on", "or", "the", "to", "via", "with", "without", "using", "use",
    "rule", "detect", "detects", "detection", "suspicious", "possible",
    "potential", "activity", "behavior", "event", "execution", "attempt",
    "ttp", "win", "windows", "lnx", "linux", "mac", "macos", "proc",
    "process", "creation", "file", "generic", "hunting", "alert", "new",
    "unknown", "uncommon", "unusual", "command", "line", "system",
    "cve", "2020", "2021", "2022", "2023", "2024", "2025", "2026", "2027",
    "exe", "dll", "dir", "temp", "tmp", "staged", "staging", "path", "name",
    "names", "seen", "exploit", "exploitation", "access", "web", "shell",
    "network", "host", "user", "script", "server", "client", "service",
})

SIGMA_TACTIC_MAP = {
    "reconnaissance": "TA0043",
    "resource-development": "TA0042",
    "resource_development": "TA0042",
    "initial-access": "TA0001",
    "initial_access": "TA0001",
    "execution": "TA0002",
    "persistence": "TA0003",
    "privilege-escalation": "TA0004",
    "privilege_escalation": "TA0004",
    "defense-evasion": "TA0005",
    "defense_evasion": "TA0005",
    "stealth": "TA0005",
    "credential-access": "TA0006",
    "credential_access": "TA0006",
    "discovery": "TA0007",
    "lateral-movement": "TA0008",
    "lateral_movement": "TA0008",
    "collection": "TA0009",
    "command-and-control": "TA0011",
    "command_and_control": "TA0011",
    "exfiltration": "TA0010",
    "impact": "TA0040",
}

LOLBIN_KEYWORDS = (
    "certutil", "mshta", "rundll32", "regsvr32", "bitsadmin", "wmic", "cscript",
    "wscript", "installutil", "regasm", "regsvcs", "msbuild", "msiexec",
    "cmstp", "forfiles", "mofcomp", "pcalua", "odbcconf", "schtasks", "at.exe",
    "hh.exe", "ieexec", "mavinject", "expand.exe", "makecab", "extrac32",
    "replace.exe", "certreq", "curl", "wget", "powershell", "pwsh", "lolbin",
)

SEVERITY_RANK = {
    "critical": 0,
    "high": 1,
    "medium": 2,
    "low": 3,
    "informational": 4,
    "unknown": 5,
}

CHANGE_RANK = {
    "modified_conflict": 0,
    "modified": 1,
    "modified_previously_skipped": 2,
    "added": 3,
    "recheck_covered": 4,
}


def sha256_bytes(data: bytes) -> str:
  return hashlib.sha256(data).hexdigest()


def sha256_file(path: pathlib.Path) -> str:
  return sha256_bytes(path.read_bytes())


def now_iso() -> str:
  return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def tokenize(text: str) -> set[str]:
  return {
      part
      for part in TOKEN_SPLIT_RE.split(text.lower())
      if len(part) >= 3 and part not in STOPWORDS
  }


def write_json_atomic(path: pathlib.Path, data: dict[str, Any]) -> None:
  path.parent.mkdir(parents=True, exist_ok=True)
  fd, tmp_name = tempfile.mkstemp(dir=path.parent, prefix=f".tmp_{path.name}_")
  try:
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
      json.dump(data, fh, indent=2, sort_keys=False)
      fh.write("\n")
    os.replace(tmp_name, path)
  except Exception:
    if os.path.exists(tmp_name):
      os.unlink(tmp_name)
    raise


def load_yaml(path: pathlib.Path) -> dict[str, Any]:
  with open(path, "r", encoding="utf-8") as fh:
    return yaml.safe_load(fh)


def load_json(path: pathlib.Path, default: dict[str, Any]) -> dict[str, Any]:
  if not path.is_file():
    return json.loads(json.dumps(default))
  with open(path, "r", encoding="utf-8") as fh:
    return json.load(fh)


def sync_git_repo(
    url: str, branch: str, dest: pathlib.Path, no_fetch: bool
) -> str:
  dest.parent.mkdir(parents=True, exist_ok=True)
  safe_cfg = [
      "-c", "core.hooksPath=/dev/null",
      "-c", "core.autocrlf=false",
      "-c", "protocol.file.allow=never",
  ]
  if not (dest / ".git").exists():
    if no_fetch:
      raise RuntimeError(f"Cached repo missing and --no-fetch set: {dest}")
    subprocess.run(
        [
            "git", *safe_cfg, "clone",
            "--depth", "1",
            "--single-branch",
            "--branch", branch,
            "--quiet",
            url,
            str(dest),
        ],
        check=True,
    )
  elif not no_fetch:
    subprocess.run(
        [
            "git", *safe_cfg, "-C", str(dest),
            "fetch", "--depth", "1", "--quiet", "origin", branch,
        ],
        check=True,
    )
    subprocess.run(
        ["git", *safe_cfg, "-C", str(dest), "reset", "--hard", "--quiet", "FETCH_HEAD"],
        check=True,
    )
  head = subprocess.check_output(
      ["git", "-C", str(dest), "rev-parse", "HEAD"], text=True
  ).strip()
  return head


def is_excluded(rel_posix: str, exclude_globs: list[str]) -> bool:
  parts = rel_posix.split("/")
  for pat in exclude_globs:
    if pat.startswith("**/") and pat.endswith("/**"):
      mid = pat[3:-3]
      if mid in parts:
        return True
    elif pat.startswith("**/"):
      suffix = pat[3:]
      if fnmatch.fnmatch(parts[-1], suffix) or fnmatch.fnmatch(rel_posix, pat):
        return True
    elif pat.endswith("/**"):
      prefix = pat[:-3].rstrip("/") + "/"
      if rel_posix.startswith(prefix):
        return True
    elif fnmatch.fnmatch(rel_posix, pat):
      return True
  return False


def match_repo_files(
    repo_dir: pathlib.Path,
    include_globs: list[str],
    exclude_globs: list[str],
) -> list[pathlib.Path]:
  found: set[pathlib.Path] = set()
  for pat in include_globs:
    for path in repo_dir.glob(pat):
      if not path.is_file():
        continue
      rel_posix = path.relative_to(repo_dir).as_posix()
      if not is_excluded(rel_posix, exclude_globs):
        found.add(path)
  return sorted(found)


def scan_prompt_injection(text: str) -> list[str]:
  hits = []
  for pat in PROMPT_INJECTION_PATTERNS:
    if pat.search(text):
      hits.append(pat.pattern)
  return hits


def parse_sigma_file(
    path: pathlib.Path, rel_posix: str, source: dict[str, Any]
) -> dict[str, Any] | None:
  try:
    raw_text = path.read_text(encoding="utf-8", errors="replace")
    docs = list(yaml.safe_load_all(raw_text))
  except (OSError, yaml.YAMLError):
    return None
  if not docs or not isinstance(docs[0], dict):
    return None
  doc = docs[0]
  if "detection" not in doc or "title" not in doc:
    return None

  filters = source.get("filters", {})
  allowed_status = {s.lower() for s in filters.get("status", [])}
  allowed_level = {lvl.lower() for lvl in filters.get("level", [])}
  status = str(doc.get("status", "unknown")).strip().lower()
  level = str(doc.get("level", "unknown")).strip().lower()
  if allowed_status and status not in allowed_status:
    return None
  if allowed_level and level not in allowed_level:
    return None

  rule_id = str(doc.get("id", "")).strip().lower()
  sigma_uuid = rule_id if re.fullmatch(r"[0-9a-f-]{32,36}", rule_id) else None
  if not rule_id:
    rule_id = f"sigma:{rel_posix}"

  tags = doc.get("tags") or []
  if not isinstance(tags, list):
    tags = [str(tags)]
  tags_str = " ".join(str(t) for t in tags)
  tactic_set = {m.upper() for m in TACTIC_RE.findall(tags_str)}
  for t in tags:
    tl = str(t).strip().lower()
    if tl.startswith("attack."):
      mapped = SIGMA_TACTIC_MAP.get(tl[7:])
      if mapped:
        tactic_set.add(mapped)
  tactics = sorted(tactic_set)
  techniques = sorted({m.upper() for m in TECHNIQUE_RE.findall(tags_str)})

  payload = {
      "title": str(doc.get("title", "")).strip(),
      "id": rule_id,
      "status": status,
      "level": level,
      "description": str(doc.get("description", "")).strip(),
      "author": str(doc.get("author", "")).strip(),
      "date": str(doc.get("date", "")).strip(),
      "modified": str(doc.get("modified", "")).strip(),
      "references": doc.get("references") or [],
      "tags": [str(t) for t in tags],
      "logsource": doc.get("logsource") or {},
      "detection": doc.get("detection") or {},
      "falsepositives": doc.get("falsepositives") or [],
  }
  text_for_scan = json.dumps(payload, default=str)
  return {
      "source_rule_id": rule_id,
      "sigma_uuid": sigma_uuid,
      "title": payload["title"],
      "level": level,
      "status": status,
      "tactics": tactics,
      "techniques": techniques,
      "logsource": payload["logsource"],
      "tags": payload["tags"],
      "payload": payload,
      "prompt_injection_matches": scan_prompt_injection(text_for_scan),
  }


def extract_md_section(text: str, heading: str) -> str:
  pattern = re.compile(
      rf"^#{1,6}\s+{re.escape(heading)}\s*$\n(.*?)(?=^#{1,6}\s+|\Z)",
      re.MULTILINE | re.DOTALL | re.IGNORECASE,
  )
  m = pattern.search(text)
  return m.group(1).strip() if m else ""


def parse_cql_markdown(
    path: pathlib.Path, rel_posix: str, source: dict[str, Any]
) -> dict[str, Any] | None:
  try:
    raw_text = path.read_text(encoding="utf-8", errors="replace")
  except OSError:
    return None
  m_title = re.search(r"^#\s+(.+)$", raw_text, re.MULTILINE)
  title = m_title.group(1).strip() if m_title else path.stem.replace("-", " ")

  code_blocks = re.findall(
      r"```(?:cql|humio|logscale|text)?\s*\n(.*?)```",
      raw_text,
      re.DOTALL | re.IGNORECASE,
  )
  query = "\n\n".join(b.strip() for b in code_blocks if b.strip())
  if not query:
    return None

  mitre_sec = extract_md_section(raw_text, "MITRE ATT&CK Mapping")
  tactics = sorted({m.upper() for m in TACTIC_RE.findall(mitre_sec + " " + raw_text)})
  techniques = sorted({m.upper() for m in TECHNIQUE_RE.findall(mitre_sec)})
  author = extract_md_section(raw_text, "Author").lstrip("*- ").strip("*")
  hypothesis = extract_md_section(raw_text, "Hypothesis")
  risk = extract_md_section(raw_text, "Technical Risk")
  refs = extract_md_section(raw_text, "References")

  # Infer tactic name from parent folder (e.g., Leads/Defense Evasion/...).
  parts = rel_posix.split("/")
  folder_tactic = parts[1] if len(parts) >= 3 else ""

  level = str(source.get("default_severity", "Medium")).strip().lower()
  rule_id = f"cql:{rel_posix}"
  payload = {
      "title": title,
      "folder_tactic": folder_tactic,
      "author": author or source.get("attribution", ""),
      "hypothesis": hypothesis,
      "technical_risk": risk,
      "mitre_section": mitre_sec,
      "references": refs,
      "cql_query": query,
  }
  text_for_scan = json.dumps(payload, default=str)
  return {
      "source_rule_id": rule_id,
      "sigma_uuid": None,
      "title": title,
      "level": level,
      "status": "hunting",
      "tactics": tactics,
      "techniques": techniques,
      "logsource": {"product": "crowdstrike", "service": "falcon_cql"},
      "tags": [folder_tactic] if folder_tactic else [],
      "payload": payload,
      "prompt_injection_matches": scan_prompt_injection(text_for_scan),
  }


def suggest_category(
    source: dict[str, Any], rel_posix: str, parsed: dict[str, Any]
) -> str:
  default_cat = source.get("default_category", "auto")
  for override in source.get("category_overrides", []):
    if rel_posix.startswith(override.get("prefix", "")):
      default_cat = override.get("category", default_cat)
      break
  if default_cat and default_cat != "auto":
    return default_cat

  ls = parsed.get("logsource") or {}
  blob = " ".join([
      rel_posix.lower(),
      parsed.get("title", "").lower(),
      str(ls.get("product", "")).lower(),
      str(ls.get("service", "")).lower(),
      str(ls.get("category", "")).lower(),
  ])

  if any(k in blob for k in ("okta", "entra", "azuread", "onelogin", "identity", "signin", "kerberos", "ldap", "mfa", "oauth", "google_workspace")):
    return "identity"
  if any(k in blob for k in ("aws", "gcp", "azure", "cloudtrail", "cloudaudit", "kubernetes", "k8s", "m365", "github", "bitbucket", "terraform", "s3", "iam")):
    return "cloud"
  if any(k in blob for k in ("network_connection", "dns_query", "zeek", "firewall", "cisco", "fortinet", "netflow", "rpc_firewall", "suricata")):
    return "network"
  if any(k in blob for k in ("webserver", "proxy", "apache", "nginx", "iis", "waf", "http")):
    return "web"
  if any(k in blob for k in LOLBIN_KEYWORDS):
    return "lolbins"
  return "endpoint"


def build_shortlist(
    parsed: dict[str, Any],
    catalog_rules: list[dict[str, Any]],
    limit: int,
    token_df: dict[str, int] | None = None,
) -> list[dict[str, Any]]:
  if not catalog_rules or limit <= 0:
    return []
  import math
  n_docs = max(1, len(catalog_rules))
  techs = set(parsed.get("techniques", []))
  parent_techs = {t.split(".")[0] for t in techs}
  tactics = set(parsed.get("tactics", []))
  title = parsed.get("title", "")
  q_tokens = tokenize(f"{title} {parsed.get('source_file', '')}")
  # Extract distinctive tokens (CVE numeric suffixes, exe/tool names).
  payload_str = json.dumps(parsed.get("payload", {}), default=str)
  cve_nums = {
      m.lower() for m in re.findall(r"\bcve[-_]\d{4}[-_](\d{4,7})\b", payload_str, re.IGNORECASE)
  }
  q_tokens.update(cve_nums)
  for m in re.findall(r"\b([A-Za-z0-9_-]{4,})\.(?:exe|dll|ps1|vbs|sh|py|jsp|php|library-ms)\b", payload_str, re.IGNORECASE):
    q_tokens.add(m.lower())

  scored: list[tuple[float, str, dict[str, Any]]] = []
  for cr in catalog_rules:
    score = 0.0
    cr_techs = set(cr.get("techniques", []))
    cr_parents = {t.split(".")[0] for t in cr_techs}
    cr_tactics = set(cr.get("tactics", []))
    cr_tokens = set(cr.get("tokens", [])) - STOPWORDS

    exact_t = techs & cr_techs
    parent_t = (parent_techs & cr_parents) - {t.split(".")[0] for t in exact_t}
    score += 4.0 * len(exact_t)
    score += 2.0 * len(parent_t)
    score += 0.5 * len(tactics & cr_tactics)

    overlap_tok = q_tokens & cr_tokens
    for tok in overlap_tok:
      df = (token_df or {}).get(tok, 1)
      idf = math.log((n_docs + 1) / (df + 1)) + 1.0
      weight = 3.0 if tok in cve_nums else 1.5
      score += weight * idf

    if score >= 6.0:
      scored.append((round(score, 2), cr.get("display_name", ""), {
          "id": cr.get("id"),
          "display_name": cr.get("display_name"),
          "owner": cr.get("owner"),
          "techniques": cr.get("techniques", []),
          "score": round(score, 2),
          "matched_tokens": sorted(overlap_tok)[:8],
          "matched_techniques": sorted(exact_t | parent_t),
      }))
  scored.sort(key=lambda x: (-x[0], x[1]))
  return [item[2] for item in scored[:limit]]


def collect_existing_rule_names() -> list[str]:
  names: set[str] = set()
  for root in (REPO_ROOT / "detection-as-code" / "rules", HUNTING_DIR, HUNT_LEADS_DIR):
    if not root.is_dir():
      continue
    for p in root.rglob("*.yaral"):
      if "_staging" in p.parts or "_template" in p.parts:
        continue
      names.add(p.stem.lower())
      try:
        m = RULE_NAME_RE.search(p.read_text(encoding="utf-8", errors="replace")[:2000])
        if m:
          names.add(m.group(1).lower())
      except OSError:
        pass
  return sorted(names)


def cmd_sync(args: argparse.Namespace) -> int:
  cfg = load_yaml(SOURCES_FILE)
  defaults = cfg.get("defaults", {})
  cache_dir = pathlib.Path(
      defaults.get("cache_dir", "~/.cache/secops-hunting-pipeline")
  ).expanduser()
  repos_dir = cache_dir / "repos"
  catalog_path = cache_dir / "secops_catalog.json"

  state = load_json(STATE_FILE, {
      "version": 1,
      "last_run": None,
      "catalog_last_synced": None,
      "sources": {},
      "seen_sigma_ids": {},
      "rules": {},
  })
  baseline = load_json(BASELINE_FILE, {"version": 1, "sources": {}})

  catalog_rules: list[dict[str, Any]] = []
  catalog_synced_at = None
  if catalog_path.is_file():
    try:
      cat = json.loads(catalog_path.read_text(encoding="utf-8"))
      catalog_rules = cat.get("remote_rules", []) + cat.get("local_rules", [])
      catalog_synced_at = cat.get("remote_synced_at")
    except (OSError, json.JSONDecodeError):
      catalog_rules = []

  token_df: collections.Counter[str] = collections.Counter()
  for cr in catalog_rules:
    for tok in set(cr.get("tokens", [])):
      token_df[tok] += 1

  selected_source_ids = (
      {s.strip() for s in args.sources.split(",") if s.strip()}
      if args.sources
      else None
  )
  global_max_review = (
      args.max_review
      if args.max_review is not None
      else int(defaults.get("max_review_per_run", 20))
  )
  shortlist_limit = int(defaults.get("shortlist_limit", 6))

  sources = sorted(
      [s for s in cfg.get("sources", []) if s.get("enabled", True)],
      key=lambda s: int(s.get("precedence", 100)),
  )

  # Sync each unique git repo once.
  repo_heads: dict[str, str] = {}
  for src in sources:
    if selected_source_ids and src["id"] not in selected_source_ids:
      continue
    if src.get("type") != "git":
      continue
    cache_key = src.get("repo_cache_key", src["id"])
    if cache_key not in repo_heads:
      repo_heads[cache_key] = sync_git_repo(
          src["url"], src.get("branch", "main"), repos_dir / cache_key, args.no_fetch
      )

  seen_sigma = dict(state.get("seen_sigma_ids", {}))
  selected_items: list[dict[str, Any]] = []
  removed_items: list[dict[str, Any]] = []
  source_summaries: list[dict[str, Any]] = []
  state_dirty = False
  baseline_dirty = False
  per_source_max = args.per_source_max

  for src in sources:
    sid = src["id"]
    if selected_source_ids and sid not in selected_source_ids:
      continue
    cache_key = src.get("repo_cache_key", sid)
    repo_dir = repos_dir / cache_key
    head_sha = repo_heads[cache_key]
    mode = src.get("mode", "backlog")
    fmt = src.get("format", "sigma")

    src_state = state["sources"].setdefault(
        sid, {"last_commit": None, "last_synced": None, "mode": mode, "seeded": False}
    )
    matched_paths = match_repo_files(
        repo_dir, src.get("include_globs", []), src.get("exclude_globs", [])
    )

    # First-run seeding for delta_only sources (or explicit --seed-only).
    if (mode == "delta_only" and not src_state.get("seeded")) or args.seed_only:
      seed_map: dict[str, str] = {}
      for p in matched_paths:
        rel_posix = p.relative_to(repo_dir).as_posix()
        parsed = (
            parse_sigma_file(p, rel_posix, src)
            if fmt == "sigma"
            else parse_cql_markdown(p, rel_posix, src)
        )
        if parsed is None:
          continue
        seed_map[rel_posix] = sha256_file(p)[:16]
      baseline["sources"][sid] = seed_map
      src_state["seeded"] = True
      src_state["last_commit"] = head_sha
      src_state["last_synced"] = now_iso()
      src_state["mode"] = mode
      state_dirty = True
      baseline_dirty = True
      source_summaries.append({
          "source_id": sid,
          "mode": mode,
          "head_commit": head_sha[:12],
          "action": "seeded_baseline",
          "seeded_count": len(seed_map),
          "selected": 0,
          "remaining_backlog": 0,
      })
      continue

    src_baseline = baseline.get("sources", {}).get(sid, {})
    current_keys: set[str] = set()
    candidates: list[dict[str, Any]] = []
    skipped_dedupe = 0
    skipped_unchanged = 0
    total_eligible = 0

    for p in matched_paths:
      rel_posix = p.relative_to(repo_dir).as_posix()
      parsed = (
          parse_sigma_file(p, rel_posix, src)
          if fmt == "sigma"
          else parse_cql_markdown(p, rel_posix, src)
      )
      if parsed is None:
        continue
      total_eligible += 1
      up_sha = sha256_file(p)
      rule_id = parsed["source_rule_id"]
      key = f"{sid}::{rule_id}"
      current_keys.add(key)

      # Cross-repo Sigma UUID deduplication.
      sigma_uuid = parsed.get("sigma_uuid")
      if sigma_uuid and sigma_uuid in seen_sigma and seen_sigma[sigma_uuid]["key"] != key:
        skipped_dedupe += 1
        continue

      # Delta-only baseline check.
      existing = state["rules"].get(key)
      if existing is None and rel_posix in src_baseline:
        if src_baseline[rel_posix] == up_sha[:16]:
          skipped_unchanged += 1
          continue
        change_type = "modified"
      elif existing is None:
        change_type = "added"
      elif existing.get("upstream_sha256") == up_sha:
        if args.recheck_covered and existing.get("status") == "skipped_covered":
          change_type = "recheck_covered"
        else:
          skipped_unchanged += 1
          continue
      else:
        # Upstream file changed after previous review.
        prev_status = existing.get("status")
        dest_rel = existing.get("dest_path")
        gen_sha = existing.get("generated_sha256")
        if prev_status in ("imported", "staged") and dest_rel:
          dest_abs = HUNTING_DIR / dest_rel
          if dest_abs.is_file() and gen_sha and sha256_file(dest_abs) != gen_sha:
            change_type = "modified_conflict"
          else:
            change_type = "modified"
        else:
          change_type = "modified_previously_skipped"

      # Reserve Sigma UUID for lower-precedence sources in this run.
      if sigma_uuid and sigma_uuid not in seen_sigma:
        seen_sigma[sigma_uuid] = {"source_id": sid, "key": key}

      # Prefer newest emerging threat year first, then severity, then path.
      year_sort = 0
      m_yr = re.search(r"\b(20\d{2})\b", rel_posix)
      if m_yr:
        year_sort = -int(m_yr.group(1))

      candidates.append({
          "_sort": (
              CHANGE_RANK.get(change_type, 9),
              year_sort,
              SEVERITY_RANK.get(parsed["level"], 5),
              rel_posix,
          ),
          "key": key,
          "source_id": sid,
          "source_url": src["url"],
          "source_license": src.get("license", "UNKNOWN"),
          "source_attribution": src.get("attribution", ""),
          "source_format": fmt,
          "source_commit": head_sha,
          "source_file": rel_posix,
          "source_rule_id": rule_id,
          "sigma_uuid": sigma_uuid,
          "upstream_sha256": up_sha,
          "change_type": change_type,
          "previous_dest_path": existing.get("dest_path") if existing else None,
          "suggested_category": (
              existing.get("dest_path", "").split("/")[0]
              if existing and existing.get("dest_path") and not existing.get("dest_path", "").startswith("_staging/")
              else suggest_category(src, rel_posix, parsed)
          ),
          "title": parsed["title"],
          "level": parsed["level"],
          "status": parsed["status"],
          "tactics": parsed["tactics"],
          "techniques": parsed["techniques"],
          "prompt_injection_flag": bool(parsed["prompt_injection_matches"]),
          "prompt_injection_matches": parsed["prompt_injection_matches"],
          "payload": parsed["payload"],
      })

    # Detect removed upstream rules.
    for key, rec in state["rules"].items():
      if rec.get("source_id") == sid and rec.get("status") in ("imported", "staged"):
        if key not in current_keys:
          removed_items.append({
              "key": key,
              "source_id": sid,
              "source_file": rec.get("source_file"),
              "dest_path": rec.get("dest_path"),
          })

    candidates.sort(key=lambda c: c["_sort"])
    src_cap = int(src.get("max_review_per_run", src.get("max_new_per_run", 5)))
    if per_source_max is not None:
      src_cap = per_source_max
    remaining_global = max(0, global_max_review - len(selected_items))
    take = min(src_cap, remaining_global, len(candidates))

    for item in candidates[:take]:
      item.pop("_sort", None)
      item["candidate_existing_rules"] = build_shortlist(
          item, catalog_rules, shortlist_limit, token_df
      )
      selected_items.append(item)

    src_state["last_commit"] = head_sha
    src_state["last_synced"] = now_iso()
    src_state["mode"] = mode
    state_dirty = True

    source_summaries.append({
        "source_id": sid,
        "mode": mode,
        "head_commit": head_sha[:12],
        "total_eligible": total_eligible,
        "skipped_unchanged": skipped_unchanged,
        "skipped_dedupe": skipped_dedupe,
        "candidates_found": len(candidates),
        "selected": take,
        "remaining_backlog": len(candidates) - take,
    })

  if not args.dry_run:
    if baseline_dirty:
      write_json_atomic(BASELINE_FILE, baseline)
    if state_dirty:
      state["catalog_last_synced"] = catalog_synced_at
      write_json_atomic(STATE_FILE, state)

  output = {
      "generated_at": now_iso(),
      "dry_run": args.dry_run,
      "catalog_loaded": bool(catalog_rules),
      "catalog_rule_count": len(catalog_rules),
      "catalog_synced_at": catalog_synced_at,
      "global_max_review": global_max_review,
      "selected_count": len(selected_items),
      "removed_count": len(removed_items),
      "existing_rule_names": collect_existing_rule_names(),
      "source_summaries": source_summaries,
      "removed": removed_items,
      "items": selected_items,
  }
  if args.out:
    out_path = pathlib.Path(args.out).expanduser()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(output, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({
        "wrote": str(out_path),
        "selected_count": len(selected_items),
        "removed_count": len(removed_items),
        "source_summaries": source_summaries,
    }, indent=2))
  else:
    print(json.dumps(output, indent=2))
  return 0


def cmd_record(args: argparse.Namespace) -> int:
  state = load_json(STATE_FILE, {
      "version": 1,
      "last_run": None,
      "catalog_last_synced": None,
      "sources": {},
      "seen_sigma_ids": {},
      "rules": {},
  })
  key = f"{args.source_id}::{args.rule_id}"
  gen_sha = None
  if args.dest_path:
    dest_abs = HUNTING_DIR / args.dest_path
    if not dest_abs.is_file():
      print(f"ERROR: --dest-path does not exist: {dest_abs}", file=sys.stderr)
      return 2
    gen_sha = sha256_file(dest_abs)

  matched = [m.strip() for m in (args.matched_rules or "").split(",") if m.strip()]
  state["rules"][key] = {
      "source_id": args.source_id,
      "source_rule_id": args.rule_id,
      "source_file": args.source_file,
      "source_commit": args.source_commit,
      "upstream_sha256": args.upstream_sha256,
      "status": args.status,
      "coverage_status": args.coverage_status,
      "matched_rules": matched,
      "rationale": args.rationale,
      "rule_name": args.rule_name or None,
      "dest_path": args.dest_path or None,
      "generated_sha256": gen_sha,
      "reviewed_at": now_iso(),
  }
  if args.sigma_uuid:
    state["seen_sigma_ids"][args.sigma_uuid.lower()] = {
        "source_id": args.source_id,
        "key": key,
    }
  state["last_run"] = now_iso()
  write_json_atomic(STATE_FILE, state)
  print(json.dumps({"recorded": key, "status": args.status, "generated_sha256": gen_sha}))
  return 0


def cmd_reindex(args: argparse.Namespace) -> int:
  cfg = load_yaml(SOURCES_FILE)
  cats = cfg.get("defaults", {}).get("category_precedence", [])
  state = load_json(STATE_FILE, {"rules": {}})

  active_rows: list[dict[str, str]] = []
  hunt_lead_rows: list[dict[str, str]] = []
  staged_rows: list[dict[str, str]] = []
  cat_counts: collections.Counter[str] = collections.Counter()
  sev_counts: collections.Counter[str] = collections.Counter()
  cov_counts: collections.Counter[str] = collections.Counter()
  src_counts: collections.Counter[str] = collections.Counter()

  for p in sorted(HUNTING_DIR.rglob("*.yaral")):
    if "_template" in p.parts:
      continue
    rel = p.relative_to(HUNTING_DIR).as_posix()
    text = p.read_text(encoding="utf-8", errors="replace")
    m_name = RULE_NAME_RE.search(text)
    rule_name = m_name.group(1) if m_name else p.stem
    meta = {k.lower(): v for k, v in META_KV_RE.findall(text[:4000])}
    row = {
        "rule_name": rule_name,
        "rel": rel,
        "category": meta.get("category", rel.split("/")[0]),
        "severity": meta.get("severity", "Unknown"),
        "technique": meta.get("technique", meta.get("mitre_attack_technique", "—")),
        "tactic": meta.get("tactic", meta.get("mitre_attack_tactic", "—")),
        "coverage": meta.get("coverage_status", "unknown"),
        "source_repo": meta.get("source_repo", "—"),
        "source_format": meta.get("source_format", "—"),
        "validated": meta.get("validated", "unknown"),
        "last_synced": meta.get("last_synced", "—"),
    }
    if rel.startswith("_staging/"):
      staged_rows.append(row)
    else:
      active_rows.append(row)
      cat_counts[rel.split("/")[0]] += 1
      sev_counts[row["severity"]] += 1
      cov_counts[row["coverage"]] += 1
      src_counts[row["source_repo"]] += 1

  if HUNT_LEADS_DIR.is_dir():
    for p in sorted(HUNT_LEADS_DIR.rglob("*.yaral")):
      if "_template" in p.parts:
        continue
      rel_hl = p.relative_to(HUNT_LEADS_DIR).as_posix()
      text = p.read_text(encoding="utf-8", errors="replace")
      m_name = RULE_NAME_RE.search(text)
      rule_name = m_name.group(1) if m_name else p.stem
      meta = {k.lower(): v for k, v in META_KV_RE.findall(text[:4000])}
      hunt_lead_rows.append({
          "rule_name": rule_name,
          "rel": f"../hunt_leads/{rel_hl}",
          "lead": rel_hl.split("/")[0] if "/" in rel_hl else "",
          "severity": meta.get("severity", "Unknown"),
          "technique": meta.get("technique", meta.get("mitre_attack_technique", "—")),
          "coverage": meta.get("coverage_status", "unknown"),
          "validated": meta.get("validated", "unknown"),
      })

  skipped_covered = sum(
      1 for r in state.get("rules", {}).values() if r.get("status") == "skipped_covered"
  )
  skipped_low = sum(
      1 for r in state.get("rules", {}).values() if r.get("status") == "skipped_low_value"
  )

  lines = [
      "# Hunting Rules Index",
      "",
      f"_Auto-generated on {now_iso()} by `scripts/sync_sources.py reindex`._",
      "",
      "## Summary",
      "",
      f"- **Active synced hunting rules:** {len(active_rows)}",
      f"- **Hunt lead / lab rules:** {len(hunt_lead_rows)}",
      f"- **Staged rules (needs review):** {len(staged_rows)}",
      f"- **Skipped (covered by curated/custom):** {skipped_covered}",
      f"- **Skipped (low value):** {skipped_low}",
      "",
  ]
  if active_rows:
    lines.append("### By Category")
    lines.append("")
    lines.append("| Category | Count |")
    lines.append("| :--- | ---: |")
    for c in cats:
      if cat_counts[c]:
        lines.append(f"| `{c}/` | {cat_counts[c]} |")
    for c, v in sorted(cat_counts.items()):
      if c not in cats:
        lines.append(f"| `{c}/` | {v} |")
    lines.append("")

    lines.append("### By Severity & Coverage")
    lines.append("")
    lines.append("| Severity | Count | Coverage Status | Count |")
    lines.append("| :--- | ---: | :--- | ---: |")
    sevs = sorted(sev_counts.items(), key=lambda x: SEVERITY_RANK.get(x[0].lower(), 9))
    covs = sorted(cov_counts.items())
    for i in range(max(len(sevs), len(covs))):
      s_k, s_v = sevs[i] if i < len(sevs) else ("", "")
      c_k, c_v = covs[i] if i < len(covs) else ("", "")
      lines.append(f"| {s_k} | {s_v} | {c_k} | {c_v} |")
    lines.append("")

    lines.append("## Active Rules")
    lines.append("")
    lines.append("| Rule | Category | Severity | Technique | Coverage | Validated | Source |")
    lines.append("| :--- | :--- | :--- | :--- | :--- | :--- | :--- |")
    for r in active_rows:
      lines.append(
          f"| [`{r['rule_name']}`]({r['rel']}) | `{r['category']}` | {r['severity']} | "
          f"{r['technique']} | {r['coverage']} | {r['validated']} | {r['source_repo']} |"
      )
    lines.append("")
  else:
    lines.append("_No active hunting rules imported yet._")
    lines.append("")

  if hunt_lead_rows:
    lines.append("## Hunt Lead / Lab Rules (`../hunt_leads/`)")
    lines.append("")
    lines.append("| Rule | Hunt Lead | Severity | Technique | Coverage | Validated |")
    lines.append("| :--- | :--- | :--- | :--- | :--- | :--- |")
    for r in hunt_lead_rows:
      lead = r["lead"]
      lines.append(
          f"| [`{r['rule_name']}`]({r['rel']}) | [`{lead}`](../hunt_leads/{lead}/README.md) | "
          f"{r['severity']} | {r['technique']} | {r['coverage']} | {r['validated']} |"
      )
    lines.append("")

  if staged_rows:
    lines.append("## Staged Rules (`_staging/`)")
    lines.append("")
    lines.append("| Rule | Bucket | Severity | Technique | Coverage | Validated |")
    lines.append("| :--- | :--- | :--- | :--- | :--- | :--- |")
    for r in staged_rows:
      bucket = r["rel"].split("/")[1] if "/" in r["rel"] else ""
      lines.append(
          f"| [`{r['rule_name']}`]({r['rel']}) | `{bucket}` | {r['severity']} | "
          f"{r['technique']} | {r['coverage']} | {r['validated']} |"
      )
    lines.append("")

  if not args.dry_run:
    INDEX_FILE.write_text("\n".join(lines), encoding="utf-8")
  print(json.dumps({
      "active_rules": len(active_rows),
      "hunt_lead_rules": len(hunt_lead_rows),
      "staged_rules": len(staged_rows),
      "skipped_covered": skipped_covered,
      "index_path": str(INDEX_FILE),
  }))
  return 0


def cmd_check_hygiene(args: argparse.Namespace) -> int:
  cfg = load_yaml(SOURCES_FILE)
  tenant_path = pathlib.Path(
      cfg.get("defaults", {}).get("tenant_config", "~/.gemini/config/rules/secops_tenant.md")
  ).expanduser()

  forbidden_literals: list[tuple[str, str]] = []
  if tenant_path.is_file():
    t_txt = tenant_path.read_text(encoding="utf-8", errors="replace")
    for key in ("projectId", "customerId"):
      m = re.search(
          rf"[*`]*\b{key}\b[*`]*\s*[:=]\s*[`\"]?([A-Za-z0-9_.-]+)[`\"]?", t_txt
      )
      if m and len(m.group(1)) >= 6:
        forbidden_literals.append((key, m.group(1)))

  errors: list[str] = []
  seen_names: dict[str, str] = {}
  dac_names: set[str] = set()
  dac_dir = REPO_ROOT / "detection-as-code" / "rules"
  if dac_dir.is_dir():
    for p in dac_dir.glob("*.yaral"):
      dac_names.add(p.stem.lower())

  resource_re = re.compile(r"projects/\d+/locations/[a-z0-9-]+/instances/[0-9a-f-]+")
  curated_id_re = re.compile(
      r"\bur_[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b",
      re.IGNORECASE,
  )
  current_user = ""
  try:
    current_user = getpass.getuser().strip()
  except Exception:
    current_user = os.environ.get("USER", "").strip()
  user_author_re = (
      re.compile(rf'^\s*author\s*=\s*"{re.escape(current_user)}"', re.M | re.I)
      if current_user and current_user.lower() not in ("root", "runner", "github", "nobody")
      else None
  )

  scan_roots = [HUNTING_DIR]
  if HUNT_LEADS_DIR.is_dir():
    scan_roots.append(HUNT_LEADS_DIR)

  for scan_root in scan_roots:
    for p in sorted(scan_root.rglob("*")):
      if not p.is_file() or p.name.startswith("."):
        continue
      rel = p.relative_to(REPO_ROOT).as_posix()
      if p.suffix in (".pyc", ".png", ".jpg", ".svg"):
        continue
      text = p.read_text(encoding="utf-8", errors="replace")

      for label, lit in forbidden_literals:
        if lit in text:
          errors.append(f"{rel}: contains tenant {label} value")
      if resource_re.search(text):
        errors.append(f"{rel}: contains full SecOps resource path (projects/.../instances/...)")
      if curated_id_re.search(text):
        errors.append(f"{rel}: contains raw curated rule UUID (use displayName instead)")

      if p.suffix == ".yaral" and "_template" not in p.parts:
        for bad_meta in ("source_format", "lab_env", "test_method", "tested_date", "test_result"):
          if re.search(rf"^\s*{bad_meta}\s*=", text, re.M):
            errors.append(f"{rel}: contains disallowed meta field '{bad_meta}'")
        if user_author_re and user_author_re.search(text):
          errors.append(f"{rel}: personal author username found (use 'GTI GSA' or upstream author)")

      if p.suffix == ".yaral" and "_staging" not in p.parts and "_template" not in p.parts:
        m = RULE_NAME_RE.search(text)
        if not m:
          errors.append(f"{rel}: missing 'rule <name> {{' declaration")
        else:
          rname = m.group(1)
          if not VALID_RULE_NAME_RE.fullmatch(rname):
            errors.append(f"{rel}: invalid rule name '{rname}' (must match [A-Za-z0-9_]+)")
          if p.stem != rname:
            errors.append(f"{rel}: filename stem '{p.stem}' != rule name '{rname}'")
          low = rname.lower()
          if low in seen_names:
            errors.append(f"{rel}: duplicate rule name '{rname}' (conflicts with {seen_names[low]})")
          seen_names[low] = rel
          if low in dac_names:
            errors.append(f"{rel}: rule name '{rname}' collides with detection-as-code/rules/{rname}.yaral")

  if errors:
    print(json.dumps({"ok": False, "errors": errors}, indent=2))
    return 1
  print(json.dumps({"ok": True, "errors": [], "checked_active_rules": len(seen_names)}))
  return 0


def main() -> int:
  parser = argparse.ArgumentParser(description=__doc__)
  sub = parser.add_subparsers(dest="cmd")

  p_sync = sub.add_parser("sync", help="Fetch upstream repos and compute review delta.")
  p_sync.add_argument("--no-fetch", action="store_true")
  p_sync.add_argument("--dry-run", action="store_true")
  p_sync.add_argument("--seed-only", action="store_true")
  p_sync.add_argument("--recheck-covered", action="store_true")
  p_sync.add_argument("--sources", default=None, help="Comma-separated source IDs.")
  p_sync.add_argument("--max-review", type=int, default=None)
  p_sync.add_argument("--per-source-max", type=int, default=None)
  p_sync.add_argument("--out", default=None, help="Write JSON bundle to this path.")

  p_rec = sub.add_parser("record", help="Record a reviewed rule decision in state.json.")
  p_rec.add_argument("--source-id", required=True)
  p_rec.add_argument("--rule-id", required=True)
  p_rec.add_argument("--source-file", required=True)
  p_rec.add_argument("--source-commit", required=True)
  p_rec.add_argument("--upstream-sha256", required=True)
  p_rec.add_argument(
      "--status",
      required=True,
      choices=["imported", "staged", "skipped_covered", "skipped_low_value"],
  )
  p_rec.add_argument(
      "--coverage-status",
      required=True,
      choices=["gap", "partial", "covered", "unverified"],
  )
  p_rec.add_argument("--matched-rules", default="")
  p_rec.add_argument("--rationale", required=True)
  p_rec.add_argument("--rule-name", default="")
  p_rec.add_argument("--dest-path", default="")
  p_rec.add_argument("--sigma-uuid", default="")

  p_idx = sub.add_parser("reindex", help="Rebuild _index.md deterministically.")
  p_idx.add_argument("--dry-run", action="store_true")

  sub.add_parser("check-hygiene", help="Verify zero leaked tenant IDs or naming collisions.")

  args = parser.parse_args()
  cmd = args.cmd or "sync"
  if cmd == "sync":
    return cmd_sync(args)
  if cmd == "record":
    return cmd_record(args)
  if cmd == "reindex":
    return cmd_reindex(args)
  if cmd == "check-hygiene":
    return cmd_check_hygiene(args)
  return 2


if __name__ == "__main__":
  sys.exit(main())
