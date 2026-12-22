#!/usr/bin/env python3
"""Automated Yubico Security Advisory sync and catalog schema validator for YubiKey Gen.

Fetches YSA-YYYY-NN advisory entries from Yubico's official security advisories page,
merges any newly published advisories into config/advisories/catalog.json for maintainer
PR review (without overwriting existing curated entries or fabricating CVEs), and validates
the catalog JSON schema.
"""

from __future__ import annotations

import argparse
import datetime
import html.parser
import json
import pathlib
import re
import sys
import urllib.request

YUBICO_ADVISORIES_URL = "https://www.yubico.com/support/security-advisories/"
YSA_LINK_RE = re.compile(r"/support/security-advisories/(ysa-\d{4}-\d{2})/?$", re.IGNORECASE)
ALLOWED_SEVERITIES = {"Info", "Low", "Moderate", "High", "Critical"}
REQUIRED_FIELDS = {
    "identifier",
    "title",
    "severity",
    "description",
    "affected_devices",
    "affected_firmware",
    "firmware_req",
    "impact",
    "recommendation",
    "source",
    "published",
    "last_verified",
    "is_local_config_finding",
}


class YubicoAdvisoryParser(html.parser.HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self._current_href: str | None = None
        self._current_id: str | None = None
        self._text_parts: list[str] = []
        self.found: dict[str, tuple[str, str]] = {}

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag.lower() != "a":
            return
        href = dict(attrs).get("href") or ""
        m = YSA_LINK_RE.search(href.strip())
        if m:
            self._current_id = m.group(1).upper()
            self._current_href = (
                href
                if href.startswith("https://")
                else f"https://www.yubico.com/support/security-advisories/{m.group(1).lower()}/"
            )
            self._text_parts = []

    def handle_data(self, data: str) -> None:
        if self._current_id is not None:
            self._text_parts.append(data)

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() == "a" and self._current_id is not None and self._current_href is not None:
            title = " ".join("".join(self._text_parts).split())
            if title and self._current_id not in self.found:
                self.found[self._current_id] = (title, self._current_href)
            self._current_id = None
            self._current_href = None
            self._text_parts = []


def sanitize_ascii(text: str) -> str:
    return text.replace("\u2014", "-").replace("\u2013", "-").strip()


def validate_catalog(data: dict) -> list[str]:
    errors: list[str] = []
    if not isinstance(data.get("catalog_version"), str) or not data["catalog_version"].strip():
        errors.append("catalog_version must be a non-empty string")
    if not isinstance(data.get("last_updated"), str) or not data["last_updated"].strip():
        errors.append("last_updated must be an RFC 3339 timestamp string")
    advisories = data.get("advisories")
    if not isinstance(advisories, list) or not advisories:
        errors.append("advisories must be a non-empty list")
        return errors

    seen_ids: set[str] = set()
    for idx, adv in enumerate(advisories):
        if not isinstance(adv, dict):
            errors.append(f"advisories[{idx}] must be a JSON object")
            continue
        missing = REQUIRED_FIELDS - set(adv.keys())
        if missing:
            errors.append(f"advisories[{idx}] missing fields: {sorted(missing)}")
            continue
        aid = adv["identifier"]
        if aid in seen_ids:
            errors.append(f"duplicate advisory identifier: {aid}")
        seen_ids.add(aid)
        if adv["severity"] not in ALLOWED_SEVERITIES:
            errors.append(f"{aid}: invalid severity '{adv['severity']}'")
        if not isinstance(adv["source"], str) or not adv["source"].startswith("https://"):
            errors.append(f"{aid}: source must be an https:// URL")
        if not isinstance(adv["affected_devices"], list) or not adv["affected_devices"]:
            errors.append(f"{aid}: affected_devices must be a non-empty list")
    return errors


def fetch_yubico_advisories(min_year: int) -> dict[str, tuple[str, str]]:
    if not YUBICO_ADVISORIES_URL.startswith("https://"):
        raise ValueError("Advisory source URL must use HTTPS.")
    req = urllib.request.Request(
        YUBICO_ADVISORIES_URL,
        headers={"User-Agent": "YubiKey-Gen-Advisory-Sync/0.1 (+https://github.com/gmassawe/yubikey-gen)"},
    )
    with urllib.request.urlopen(req, timeout=20) as resp:
        html_body = resp.read().decode("utf-8", errors="replace")

    parser = YubicoAdvisoryParser()
    parser.feed(html_body)

    filtered: dict[str, tuple[str, str]] = {}
    for ysa_id, (title, url) in sorted(parser.found.items()):
        year = int(ysa_id.split("-")[1])
        if year >= min_year:
            filtered[ysa_id] = (sanitize_ascii(title), url)
    return filtered


def main() -> int:
    ap = argparse.ArgumentParser(description="Sync and validate YubiKey Gen advisory catalog.")
    ap.add_argument(
        "--catalog",
        default=str(pathlib.Path(__file__).resolve().parent.parent / "config/advisories/catalog.json"),
        help="Path to config/advisories/catalog.json",
    )
    ap.add_argument(
        "--min-year",
        type=int,
        default=2024,
        help="Minimum YSA advisory year to import when syncing from Yubico (default: 2024).",
    )
    ap.add_argument(
        "--validate-only",
        action="store_true",
        help="Validate catalog.json schema offline without making any network request.",
    )
    args = ap.parse_args()

    catalog_path = pathlib.Path(args.catalog)
    data = json.loads(catalog_path.read_text(encoding="utf-8"))

    errors = validate_catalog(data)
    if errors:
        print("Catalog validation failed:", file=sys.stderr)
        for err in errors:
            print(f"  - {err}", file=sys.stderr)
        return 1

    if args.validate_only:
        print(
            f"Catalog valid: v{data['catalog_version']} ({len(data['advisories'])} advisories)"
        )
        return 0

    discovered = fetch_yubico_advisories(args.min_year)
    existing_ids = {a["identifier"] for a in data["advisories"]}
    today = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d")
    now_iso = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    added: list[str] = []
    for ysa_id, (title, url) in discovered.items():
        if ysa_id in existing_ids:
            continue
        clean_title = re.sub(r"^YSA-\d{4}-\d{2}\s*[-:]?\s*", "", title, flags=re.IGNORECASE).strip()
        if not clean_title:
            clean_title = f"Yubico Security Advisory {ysa_id}"
        data["advisories"].append(
            {
                "identifier": ysa_id,
                "title": clean_title,
                "severity": "Moderate",
                "description": (
                    f"Newly published Yubico advisory {ysa_id}. Review official advisory details "
                    "and populate exact affected firmware requirements before merging."
                ),
                "affected_devices": ["Review official Yubico advisory for affected models"],
                "affected_firmware": "Review official Yubico advisory",
                "firmware_req": None,
                "impact": "See authoritative Yubico security advisory for verified impact details.",
                "recommendation": f"Review remediation guidance at {url} before deploying.",
                "source": url,
                "published": today,
                "last_verified": today,
                "is_local_config_finding": False,
            }
        )
        added.append(ysa_id)

    if not added:
        print(f"No new Yubico advisories since {args.min_year} (catalog v{data['catalog_version']}).")
        return 0

    data["catalog_version"] = datetime.datetime.now(datetime.timezone.utc).strftime("%Y.%m.%d-1")
    data["last_updated"] = now_iso

    errors = validate_catalog(data)
    if errors:
        print("Post-merge validation failed:", file=sys.stderr)
        for err in errors:
            print(f"  - {err}", file=sys.stderr)
        return 1

    catalog_path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    print(f"Added {len(added)} new advisory draft(s): {', '.join(added)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
