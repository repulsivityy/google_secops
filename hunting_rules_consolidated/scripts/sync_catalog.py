#!/usr/bin/env python3
"""Syncs Google SecOps curated + custom rule metadata into a local cache.

Reads tenant defaults from ~/.gemini/config/rules/secops_tenant.md at runtime
and stores the metadata-only index at:
  ~/.cache/secops-hunting-pipeline/secops_catalog.json (mode 0600)

Never writes tenant IDs, access tokens, or YARA-L rule text into the Git repo.
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import pathlib
import re
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

import yaml

SCRIPT_DIR = pathlib.Path(__file__).resolve().parent
HUNTING_DIR = SCRIPT_DIR.parent
REPO_ROOT = HUNTING_DIR.parent
SOURCES_FILE = HUNTING_DIR / "sources.yaml"

TACTIC_RE = re.compile(r"\b(ta\d{4})\b", re.IGNORECASE)
TECHNIQUE_RE = re.compile(r"\b(t\d{4}(?:\.\d{3})?)\b", re.IGNORECASE)
TOKEN_SPLIT_RE = re.compile(r"[^a-z0-9]+")
RULE_NAME_RE = re.compile(r"\brule\s+([A-Za-z_][A-Za-z0-9_]*)\s*\{")
META_KV_RE = re.compile(r'^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*"([^"]*)"', re.MULTILINE)

STOPWORDS = frozenset({
    "a", "an", "and", "as", "at", "by", "for", "from", "in", "into", "is",
    "of", "on", "or", "the", "to", "via", "with", "without", "using", "use",
    "rule", "detect", "detects", "detection", "suspicious", "possible",
    "potential", "activity", "behavior", "event", "execution", "attempt",
    "ttp", "win", "windows", "lnx", "linux", "mac", "macos", "proc",
    "process", "creation", "file", "generic", "hunting", "alert",
})


def tokenize(text: str) -> list[str]:
  tokens = []
  for part in TOKEN_SPLIT_RE.split(text.lower()):
    if len(part) >= 3 and part not in STOPWORDS:
      tokens.append(part)
  return sorted(set(tokens))


def parse_tenant_config(path: pathlib.Path) -> dict[str, str] | None:
  expanded = path.expanduser()
  if not expanded.is_file():
    return None
  text = expanded.read_text(encoding="utf-8", errors="replace")
  result: dict[str, str] = {}
  for key in ("projectId", "customerId", "region"):
    match = re.search(
        rf"[*`]*\b{key}\b[*`]*\s*[:=]\s*[`\"]?([A-Za-z0-9_.-]+)[`\"]?", text
    )
    if match:
      result[key] = match.group(1)
  if all(k in result for k in ("projectId", "customerId", "region")):
    return result
  return None


def get_adc_token() -> tuple[str | None, str | None]:
  try:
    out = subprocess.check_output(
        ["gcloud", "auth", "application-default", "print-access-token"],
        text=True,
        stderr=subprocess.PIPE,
        timeout=20,
    ).strip()
    if not out:
      return None, "Empty ADC token returned by gcloud."
    return out, None
  except FileNotFoundError:
    return None, "gcloud binary not found in PATH."
  except subprocess.CalledProcessError as exc:
    err = (exc.stderr or str(exc)).strip().splitlines()
    return None, f"gcloud ADC error: {err[-1] if err else 'unknown'}"
  except subprocess.TimeoutExpired:
    return None, "gcloud ADC token request timed out."


def fetch_rules_page(
    base_url: str,
    token: str,
    project_id: str,
    filter_expr: str | None,
    page_token: str | None,
) -> dict[str, Any]:
  params: dict[str, str] = {"view": "CONFIG_ONLY", "pageSize": "5000"}
  if filter_expr:
    params["filter"] = filter_expr
  if page_token:
    params["pageToken"] = page_token
  url = f"{base_url}/rules?{urllib.parse.urlencode(params)}"
  req = urllib.request.Request(
      url,
      headers={
          "Authorization": f"Bearer {token}",
          "X-Goog-User-Project": project_id,
          "User-Agent": "secops-hunting-pipeline/1.0",
      },
  )
  with urllib.request.urlopen(req, timeout=45) as resp:
    return json.loads(resp.read().decode("utf-8"))


def fetch_all_remote_rules(
    tenant: dict[str, str], token: str
) -> list[dict[str, Any]]:
  region = tenant["region"]
  project_id = tenant["projectId"]
  customer_id = tenant["customerId"]
  base_url = (
      f"https://{region}-chronicle.googleapis.com/v1alpha/"
      f"projects/{project_id}/locations/{region}/instances/{customer_id}"
  )
  entries: list[dict[str, Any]] = []
  seen_ids: set[str] = set()

  for filter_expr, default_owner in (
      ('rule_owner:"GOOGLE"', "GOOGLE"),
      (None, "CUSTOMER"),
  ):
    page_token: str | None = None
    while True:
      body = fetch_rules_page(
          base_url, token, project_id, filter_expr, page_token
      )
      for rule in body.get("rules", []):
        name = rule.get("name", "")
        rule_id = name.rsplit("/", 1)[-1] if "/" in name else name
        if not rule_id or rule_id in seen_ids:
          continue
        seen_ids.add(rule_id)
        display_name = rule.get("displayName", rule_id)
        tags_raw = " ".join(rule.get("tags", []))
        tactics = sorted({m.upper() for m in TACTIC_RE.findall(tags_raw)})
        techniques = sorted({m.upper() for m in TECHNIQUE_RE.findall(tags_raw)})
        entries.append({
            "id": rule_id,
            "display_name": display_name,
            "owner": rule.get("ruleOwner", default_owner),
            "language": rule.get("ruleLanguage", "YARA_L"),
            "tactics": tactics,
            "techniques": techniques,
            "tokens": tokenize(display_name),
        })
      page_token = body.get("nextPageToken")
      if not page_token:
        break
  return entries


def index_local_yaral(
    directories: list[tuple[pathlib.Path, str]],
) -> list[dict[str, Any]]:
  entries: list[dict[str, Any]] = []
  for root, owner in directories:
    if not root.is_dir():
      continue
    for path in sorted(root.rglob("*.yaral")):
      if "_staging" in path.parts or "_template" in path.parts:
        continue
      try:
        text = path.read_text(encoding="utf-8", errors="replace")
      except OSError:
        continue
      m_name = RULE_NAME_RE.search(text)
      display_name = m_name.group(1) if m_name else path.stem
      meta = {k.lower(): v for k, v in META_KV_RE.findall(text[:4000])}
      mitre_blob = " ".join(
          meta.get(k, "")
          for k in (
              "tactic",
              "technique",
              "mitre_attack_tactic",
              "mitre_attack_technique",
              "mitre_attack_url",
          )
      )
      tactics = sorted({m.upper() for m in TACTIC_RE.findall(mitre_blob)})
      techniques = sorted({m.upper() for m in TECHNIQUE_RE.findall(mitre_blob)})
      desc = meta.get("description", "")
      rel = str(path.relative_to(REPO_ROOT))
      entries.append({
          "id": f"local:{rel}",
          "display_name": display_name,
          "owner": owner,
          "language": "YARA_L",
          "tactics": tactics,
          "techniques": techniques,
          "tokens": tokenize(display_name),
      })
  return entries


def write_private_json(path: pathlib.Path, data: dict[str, Any]) -> None:
  path.parent.mkdir(parents=True, exist_ok=True)
  os.chmod(path.parent, 0o700)
  fd, tmp_name = tempfile.mkstemp(dir=path.parent, prefix=".tmp_catalog_")
  try:
    os.chmod(tmp_name, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
      json.dump(data, fh, indent=2)
      fh.write("\n")
    os.replace(tmp_name, path)
  except Exception:
    if os.path.exists(tmp_name):
      os.unlink(tmp_name)
    raise


def load_config() -> dict[str, Any]:
  with open(SOURCES_FILE, "r", encoding="utf-8") as fh:
    return yaml.safe_load(fh)


def main() -> int:
  parser = argparse.ArgumentParser(description=__doc__)
  parser.add_argument(
      "--force", action="store_true", help="Refresh remote catalog even if fresh."
  )
  parser.add_argument(
      "--strict",
      action="store_true",
      help="Exit non-zero if remote catalog cannot be refreshed.",
  )
  parser.add_argument(
      "--max-age-hours",
      type=float,
      default=None,
      help="Override catalog_max_age_hours from sources.yaml.",
  )
  args = parser.parse_args()

  cfg = load_config()
  defaults = cfg.get("defaults", {})
  cache_dir = pathlib.Path(
      defaults.get("cache_dir", "~/.cache/secops-hunting-pipeline")
  ).expanduser()
  catalog_path = cache_dir / "secops_catalog.json"
  tenant_path = pathlib.Path(
      defaults.get("tenant_config", "~/.gemini/config/rules/secops_tenant.md")
  )
  max_age_hours = (
      args.max_age_hours
      if args.max_age_hours is not None
      else float(defaults.get("catalog_max_age_hours", 24))
  )

  existing_catalog: dict[str, Any] | None = None
  cache_age_hours: float | None = None
  if catalog_path.is_file():
    try:
      existing_catalog = json.loads(catalog_path.read_text(encoding="utf-8"))
      mtime = catalog_path.stat().st_mtime
      cache_age_hours = round((time.time() - mtime) / 3600.0, 2)
    except (OSError, json.JSONDecodeError):
      existing_catalog = None

  local_entries = index_local_yaral([
      (REPO_ROOT / "detection-as-code" / "rules", "LOCAL_DAC"),
      (HUNTING_DIR, "LOCAL_HUNTING"),
      (REPO_ROOT / "hunt_leads", "LOCAL_HUNT_LEADS"),
  ])

  now_iso = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

  if (
      not args.force
      and existing_catalog is not None
      and cache_age_hours is not None
      and cache_age_hours < max_age_hours
  ):
    existing_catalog["local_rules"] = local_entries
    write_private_json(catalog_path, existing_catalog)
    counts = existing_catalog.get("counts", {})
    print(json.dumps({
        "status": "fresh_cache",
        "adc_ok": True,
        "catalog_path": str(catalog_path),
        "remote_synced_at": existing_catalog.get("remote_synced_at"),
        "cache_age_hours": cache_age_hours,
        "curated_count": counts.get("GOOGLE", 0),
        "custom_count": counts.get("CUSTOMER", 0),
        "local_count": len(local_entries),
    }))
    return 0

  tenant = parse_tenant_config(tenant_path)
  if tenant is None:
    msg = f"Could not parse projectId/customerId/region from {tenant_path}"
    status = "stale_cache_no_tenant" if existing_catalog else "missing_no_tenant"
    print(json.dumps({
        "status": status,
        "adc_ok": False,
        "error": msg,
        "catalog_path": str(catalog_path) if existing_catalog else None,
        "cache_age_hours": cache_age_hours,
        "local_count": len(local_entries),
    }))
    return 1 if args.strict else 0

  token, tok_err = get_adc_token()
  if token is None:
    status = "stale_cache_adc_error" if existing_catalog else "missing_adc_error"
    if existing_catalog is not None:
      existing_catalog["local_rules"] = local_entries
      write_private_json(catalog_path, existing_catalog)
    print(json.dumps({
        "status": status,
        "adc_ok": False,
        "error": tok_err,
        "hint": "Re-run: gcloud auth application-default login",
        "catalog_path": str(catalog_path) if existing_catalog else None,
        "cache_age_hours": cache_age_hours,
        "local_count": len(local_entries),
    }))
    return 1 if args.strict else 0

  try:
    remote_entries = fetch_all_remote_rules(tenant, token)
  except (urllib.error.URLError, urllib.error.HTTPError, TimeoutError, json.JSONDecodeError) as exc:
    status = "stale_cache_api_error" if existing_catalog else "missing_api_error"
    if existing_catalog is not None:
      existing_catalog["local_rules"] = local_entries
      write_private_json(catalog_path, existing_catalog)
    print(json.dumps({
        "status": status,
        "adc_ok": False,
        "error": f"Chronicle API error: {exc}",
        "catalog_path": str(catalog_path) if existing_catalog else None,
        "cache_age_hours": cache_age_hours,
        "local_count": len(local_entries),
    }))
    return 1 if args.strict else 0

  counts: dict[str, int] = {}
  for entry in remote_entries:
    owner = entry.get("owner", "UNKNOWN")
    counts[owner] = counts.get(owner, 0) + 1

  catalog_data = {
      "version": 1,
      "remote_synced_at": now_iso,
      "counts": counts,
      "remote_rules": remote_entries,
      "local_rules": local_entries,
  }
  write_private_json(catalog_path, catalog_data)

  print(json.dumps({
      "status": "refreshed",
      "adc_ok": True,
      "catalog_path": str(catalog_path),
      "remote_synced_at": now_iso,
      "cache_age_hours": 0.0,
      "curated_count": counts.get("GOOGLE", 0),
      "custom_count": counts.get("CUSTOMER", 0),
      "local_count": len(local_entries),
  }))
  return 0


if __name__ == "__main__":
  sys.exit(main())
