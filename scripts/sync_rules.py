#!/usr/bin/env python3
"""
Automated Quantumult X Rule Builder & Synchronizer.

Fetches actively maintained upstream rule repositories (Repcz/Tool, MetaCubeX/meta-rules-dat,
Loyalsoldier/surge-rules, TG-Twilight/AWAvenue-Ads-Rule, ACL4SSR), merges local custom patches
from rules_config/patches/, strips polluted domains, performs suffix-tree & CIDR compression
plus cross-category deduplication, and writes clean Quantumult X .list files to remote/filter_remote/.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import datetime as dt
import ipaddress
import json
import re
import sys
import urllib.error
import urllib.request
from pathlib import Path
from typing import Iterable

REPO_ROOT = Path(__file__).resolve().parent.parent
CONFIG_DIR = REPO_ROOT / "rules_config"
DEFAULT_CONFIG_PATH = CONFIG_DIR / "sources.json"
OUTPUT_DIR = REPO_ROOT / "remote" / "filter_remote"

USER_AGENT = "Mozilla/5.0 (compatible; QuantumultX-Rules-Sync/1.0; +https://github.com/amliuxin/QuantumultX_Rules)"

# Rule type canonical mapping -> Quantumult X filter syntax
RULE_TYPE_MAP: dict[str, str] = {
    "HOST": "HOST",
    "DOMAIN": "HOST",
    "HOST-SUFFIX": "HOST-SUFFIX",
    "DOMAIN-SUFFIX": "HOST-SUFFIX",
    "HOST-KEYWORD": "HOST-KEYWORD",
    "DOMAIN-KEYWORD": "HOST-KEYWORD",
    "HOST-WILDCARD": "HOST-WILDCARD",
    "DOMAIN-WILDCARD": "HOST-WILDCARD",
    "USER-AGENT": "USER-AGENT",
    "IP-CIDR": "IP-CIDR",
    "IP-CIDR6": "IP6-CIDR",
    "IP6-CIDR": "IP6-CIDR",
    "IP-ASN": "IP-ASN",
    "GEOIP": "GEOIP",
}

# Unsupported Surge/Clash rule types that must be skipped for Quantumult X compatibility
UNSUPPORTED_TYPES: set[str] = {
    "PROCESS-NAME",
    "PROCESS-PATH",
    "URL-REGEX",
    "DOMAIN-REGEX",
    "AND",
    "OR",
    "NOT",
    "DEST-PORT",
    "SRC-PORT",
    "IN-PORT",
    "SRC-IP-CIDR",
    "RULE-SET",
    "DOMAIN-SET",
    "SUBNET",
    "PROTOCOL",
    "NETWORK",
    "UID",
    "DSCP",
}

VALID_DOMAIN_RE = re.compile(r"^[a-z0-9](?:[a-z0-9_-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9_-]*[a-z0-9])?)*$")
ALLOWED_SINGLE_LABEL_DOMAINS = {
    "cn",
    "localhost",
    "local",
    "localdomain",
    "internal",
    "intranet",
    "corp",
    "private",
    "lan",
    "home",
    "test",
    "example",
    "invalid",
    "youtube",
    "google",
}

RULE_ORDER = [
    "HOST",
    "HOST-SUFFIX",
    "HOST-WILDCARD",
    "HOST-KEYWORD",
    "USER-AGENT",
    "IP-CIDR",
    "IP6-CIDR",
    "IP-ASN",
    "GEOIP",
]


def is_valid_domain(domain: str) -> bool:
    if not domain or len(domain) > 253:
        return False
    if "." not in domain:
        return domain in ALLOWED_SINGLE_LABEL_DOMAINS or domain.startswith("xn--")
    return bool(VALID_DOMAIN_RE.match(domain))


def is_under_suffix(domain: str, suffix_set: set[str], include_self: bool = True) -> bool:
    if not suffix_set:
        return False
    if include_self and domain in suffix_set:
        return True
    idx = domain.find(".")
    while idx != -1:
        parent = domain[idx + 1 :]
        if parent in suffix_set:
            return True
        idx = domain.find(".", idx + 1)
    return False


def strip_inline_comment(line: str) -> str:
    for marker in (" #", "\t#", " //", "\t//", " ;", "\t;"):
        pos = line.find(marker)
        if pos != -1:
            line = line[:pos]
    return line.strip()


def parse_rule_line(raw_line: str) -> tuple[str, str] | None:
    """Parse a single line from QX / Surge / Clash / MetaCubeX / Loyalsoldier / v2fly formats."""
    line = raw_line.strip()
    if not line:
        return None
    if line.startswith(("#", ";", "//", "!", "[")):
        return None
    if line == "payload:":
        return None

    # Handle YAML list item: - '+.example.com' or - DOMAIN-SUFFIX,example.com
    if line.startswith("- ") or line.startswith("-\t"):
        line = line[1:].strip()

    line = strip_inline_comment(line)
    if (line.startswith("'") and line.endswith("'")) or (line.startswith('"') and line.endswith('"')):
        line = line[1:-1].strip()
    if not line:
        return None

    # AdGuard / hosts style fallback if any sneaks into ad lists
    if line.startswith("||") and line.endswith("^"):
        dom = line[2:-1].strip().lower().lstrip(".")
        if is_valid_domain(dom):
            return ("HOST-SUFFIX", dom)
        return None
    if line.startswith(("0.0.0.0 ", "127.0.0.1 ")):
        parts = line.split()
        if len(parts) >= 2:
            dom = parts[1].strip().lower()
            if dom not in ("localhost", "0.0.0.0", "127.0.0.1") and is_valid_domain(dom):
                return ("HOST", dom)
        return None

    # v2fly prefixes: domain:, full:, keyword:, regexp:
    if ":" in line and "," not in line and not any(c in line for c in ("/", " ")):
        prefix, _, rest = line.partition(":")
        p_low = prefix.lower()
        if p_low == "domain":
            dom = rest.strip().lower().strip(".")
            return ("HOST-SUFFIX", dom) if is_valid_domain(dom) else None
        if p_low == "full":
            dom = rest.strip().lower().strip(".")
            return ("HOST", dom) if is_valid_domain(dom) else None
        if p_low == "keyword":
            kw = rest.strip().lower()
            return ("HOST-KEYWORD", kw) if kw else None
        if p_low == "regexp":
            return None

    # Comma-separated classical rule: TYPE,VALUE[,POLICY][,OPTIONS]
    if "," in line:
        parts = [p.strip() for p in line.split(",")]
        if len(parts) < 2:
            return None
        raw_type = parts[0].upper()
        if raw_type in UNSUPPORTED_TYPES:
            return None
        qx_type = RULE_TYPE_MAP.get(raw_type)
        if not qx_type:
            return None
        val = parts[1].strip()
        return normalize_typed_rule(qx_type, val)

    # Plain single-token format (MetaCubeX geosite .list / Loyalsoldier DOMAIN-SET & CIDR .txt)
    token = line.strip()
    if token.startswith("+."):
        dom = token[2:].lower().strip(".")
        if "*" in dom:
            return ("HOST-WILDCARD", dom)
        return ("HOST-SUFFIX", dom) if is_valid_domain(dom) else None
    if token.startswith("."):
        dom = token[1:].lower().strip(".")
        if "*" in dom:
            return ("HOST-WILDCARD", dom)
        return ("HOST-SUFFIX", dom) if is_valid_domain(dom) else None
    if "*" in token:
        return ("HOST-WILDCARD", token.lower())

    # Check if bare token is an IPv4 / IPv6 CIDR (e.g., Loyalsoldier cncidr.txt / telegramcidr.txt)
    if "/" in token or ":" in token:
        try:
            net = ipaddress.ip_network(token, strict=False)
            if isinstance(net, ipaddress.IPv6Network):
                if net.network_address.ipv4_mapped is not None:
                    return None
                return ("IP6-CIDR", str(net))
            return ("IP-CIDR", str(net))
        except ValueError:
            return None

    dom = token.lower().strip(".")
    if is_valid_domain(dom):
        return ("HOST", dom)
    return None


def normalize_typed_rule(qx_type: str, val: str) -> tuple[str, str] | None:
    if not val:
        return None
    if qx_type in ("HOST", "HOST-SUFFIX"):
        dom = val.lower().strip().strip(".")
        if "*" in dom or "?" in dom:
            return ("HOST-WILDCARD", dom)
        if not is_valid_domain(dom):
            return None
        return (qx_type, dom)
    if qx_type == "HOST-KEYWORD":
        kw = val.lower().strip()
        if kw.startswith(".") and is_valid_domain(kw[1:]):
            kw = kw[1:]
        return ("HOST-KEYWORD", kw) if kw else None
    if qx_type == "HOST-WILDCARD":
        pat = val.lower().strip()
        return ("HOST-WILDCARD", pat) if pat else None
    if qx_type == "USER-AGENT":
        ua = val.strip()
        return ("USER-AGENT", ua) if ua else None
    if qx_type in ("IP-CIDR", "IP6-CIDR"):
        try:
            net = ipaddress.ip_network(val, strict=False)
        except ValueError:
            return None
        if isinstance(net, ipaddress.IPv6Network):
            # Drop bloated IPv4-mapped IPv6 /128 entries (e.g. ::ffff:115.236.128.80/128)
            if net.network_address.ipv4_mapped is not None:
                return None
            return ("IP6-CIDR", str(net))
        return ("IP-CIDR", str(net))
    if qx_type == "IP-ASN":
        asn = val.upper().lstrip("AS").strip()
        return ("IP-ASN", asn) if asn.isdigit() else None
    if qx_type == "GEOIP":
        code = val.lower().strip()
        return ("GEOIP", code) if code.isalpha() else None
    return None


def fetch_url(url: str, timeout: int = 30) -> str:
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        raw = resp.read()
    return raw.decode("utf-8", errors="replace")


def parse_lines(lines: Iterable[str]) -> list[tuple[str, str]]:
    parsed: list[tuple[str, str]] = []
    for line in lines:
        item = parse_rule_line(line)
        if item is not None:
            parsed.append(item)
    return parsed


def compress_and_filter_rules(
    rules: Iterable[tuple[str, str]],
    exclude_exact_domains: set[str],
    exclude_suffixes: set[str],
    prior_hosts: set[str],
    prior_suffixes: set[str],
    prior_other: set[tuple[str, str]],
    prune_by_prior_suffix: bool,
) -> list[tuple[str, str]]:
    """Filter excluded domains, compress intra-file suffixes & CIDRs, and deduplicate against prior lists."""
    hosts: set[str] = set()
    suffixes: set[str] = set()
    ipv4_nets: list[ipaddress.IPv4Network] = []
    ipv6_nets: list[ipaddress.IPv6Network] = []
    others_by_type: dict[str, set[str]] = {t: set() for t in RULE_ORDER}

    for r_type, r_val in rules:
        if r_type in ("HOST", "HOST-SUFFIX"):
            if r_val in exclude_exact_domains:
                continue
            if is_under_suffix(r_val, exclude_suffixes, include_self=True):
                continue
            if r_type == "HOST":
                if r_val in prior_hosts:
                    continue
                if prune_by_prior_suffix and is_under_suffix(r_val, prior_suffixes, include_self=True):
                    continue
                hosts.add(r_val)
            else:
                if r_val in prior_suffixes:
                    continue
                if prune_by_prior_suffix and is_under_suffix(r_val, prior_suffixes, include_self=True):
                    continue
                suffixes.add(r_val)
        elif r_type == "IP-CIDR":
            if (r_type, r_val) not in prior_other:
                ipv4_nets.append(ipaddress.IPv4Network(r_val, strict=False))
        elif r_type == "IP6-CIDR":
            if (r_type, r_val) not in prior_other:
                ipv6_nets.append(ipaddress.IPv6Network(r_val, strict=False))
        else:
            if r_type == "HOST-KEYWORD":
                if r_val in exclude_exact_domains or r_val in exclude_suffixes:
                    continue
            if (r_type, r_val) not in prior_other:
                others_by_type[r_type].add(r_val)

    # Intra-file suffix compression: drop child HOST-SUFFIX if parent HOST-SUFFIX is in the same file
    minimal_suffixes = {
        s for s in suffixes if not is_under_suffix(s, suffixes, include_self=False)
    }
    # Drop HOST if covered by any HOST-SUFFIX in the same file
    minimal_hosts = {
        h for h in hosts if not is_under_suffix(h, minimal_suffixes, include_self=True)
    }

    collapsed_v4 = [str(net) for net in ipaddress.collapse_addresses(ipv4_nets)] if ipv4_nets else []
    collapsed_v6 = [str(net) for net in ipaddress.collapse_addresses(ipv6_nets)] if ipv6_nets else []

    result: list[tuple[str, str]] = []
    for h in sorted(minimal_hosts):
        result.append(("HOST", h))
    for s in sorted(minimal_suffixes):
        result.append(("HOST-SUFFIX", s))
    for t in ("HOST-WILDCARD", "HOST-KEYWORD", "USER-AGENT"):
        for v in sorted(others_by_type[t]):
            result.append((t, v))
    for cidr in collapsed_v4:
        result.append(("IP-CIDR", cidr))
    for cidr6 in collapsed_v6:
        result.append(("IP6-CIDR", cidr6))
    for asn in sorted(others_by_type["IP-ASN"], key=lambda x: int(x)):
        result.append(("IP-ASN", asn))
    for geo in sorted(others_by_type["GEOIP"]):
        result.append(("GEOIP", geo))

    return result


def render_list_file(
    category: dict,
    rules: list[tuple[str, str]],
    used_sources: list[str],
    updated_date: str,
) -> str:
    counts: dict[str, int] = {}
    for r_type, _ in rules:
        counts[r_type] = counts.get(r_type, 0) + 1

    header = [
        f"# NAME: {category['name']}",
        f"# DESCRIPTION: {category.get('description', '')}",
        f"# POLICY: {category.get('policy_hint', '')}",
        f"# UPDATED: {updated_date}",
    ]
    if used_sources:
        header.append(f"# SOURCES: {', '.join(used_sources)}")
    for r_type in RULE_ORDER:
        if counts.get(r_type):
            header.append(f"# {r_type}: {counts[r_type]}")
    header.append(f"# TOTAL: {len(rules)}")
    header.append("")

    body = [f"{r_type},{r_val}" for r_type, r_val in rules]
    return "\n".join(header + body) + "\n"


def short_source_label(url: str) -> str:
    m = re.match(r"https?://raw\.githubusercontent\.com/([^/]+/[^/]+)/[^/]+/(.+)", url)
    if m:
        repo, path = m.group(1), Path(m.group(2)).name
        return f"{repo}:{path}"
    return url


def main() -> int:
    parser = argparse.ArgumentParser(description="Sync and build Quantumult X filter_remote rules.")
    parser.add_argument("--config", type=Path, default=DEFAULT_CONFIG_PATH, help="Path to sources.json")
    parser.add_argument("--output-dir", type=Path, default=OUTPUT_DIR, help="Output directory for .list files")
    parser.add_argument("--only", nargs="*", help="Only build specified category names (note: disables full prior dedup)")
    parser.add_argument("--dry-run", action="store_true", help="Fetch and validate without writing output files")
    parser.add_argument("--timeout", type=int, default=30, help="HTTP request timeout in seconds")
    args = parser.parse_args()

    config = json.loads(args.config.read_text(encoding="utf-8"))
    categories: list[dict] = config["categories"]
    if args.only:
        wanted = set(args.only)
        categories = [c for c in categories if c["name"] in wanted]
        if not categories:
            print(f"[ERROR] No matching categories found for --only {args.only}", file=sys.stderr)
            return 1

    # Collect unique upstream URLs and fetch concurrently
    url_meta: dict[str, bool] = {}  # url -> is_required (True if any category marks it non-optional)
    for cat in categories:
        for up in cat.get("upstreams", []):
            url = up["url"] if isinstance(up, dict) else up
            optional = up.get("optional", False) if isinstance(up, dict) else False
            url_meta[url] = url_meta.get(url, False) or (not optional)

    print(f"[*] Fetching {len(url_meta)} upstream rule URLs concurrently...")
    fetched_texts: dict[str, str] = {}
    errors: list[str] = []

    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        future_to_url = {pool.submit(fetch_url, url, args.timeout): url for url in url_meta}
        for fut in concurrent.futures.as_completed(future_to_url):
            url = future_to_url[fut]
            label = short_source_label(url)
            try:
                content = fut.result()
                fetched_texts[url] = content
                print(f"  [OK] {label} ({len(content):,} bytes)")
            except Exception as exc:
                is_req = url_meta[url]
                tag = "FAIL-REQUIRED" if is_req else "SKIP-OPTIONAL"
                print(f"  [{tag}] {label} -> {exc}")
                if is_req:
                    errors.append(f"Required upstream failed: {url} ({exc})")

    if errors:
        for err in errors:
            print(f"[ERROR] {err}", file=sys.stderr)
        return 1

    # Build categories in priority order
    built_rules: dict[str, list[tuple[str, str]]] = {}
    built_hosts: dict[str, set[str]] = {}
    built_suffixes: dict[str, set[str]] = {}
    built_other: dict[str, set[tuple[str, str]]] = {}
    rendered_outputs: dict[Path, str] = {}
    today_str = dt.date.today().isoformat()

    print("\n[*] Compiling, cleaning, and deduplicating Quantumult X rule lists...")
    for cat in categories:
        name = cat["name"]
        raw_rules: list[tuple[str, str]] = []
        used_labels: list[str] = []

        # 1. Local patch first
        patch_rel = cat.get("patch")
        if patch_rel:
            patch_path = (args.config.parent / patch_rel).resolve()
            if not patch_path.exists():
                print(f"[ERROR] Missing patch file: {patch_path}", file=sys.stderr)
                return 1
            patch_rules = parse_lines(patch_path.read_text(encoding="utf-8").splitlines())
            raw_rules.extend(patch_rules)
            used_labels.append(f"local:{patch_path.name}")

        # 2. Upstream sources
        for up in cat.get("upstreams", []):
            url = up["url"] if isinstance(up, dict) else up
            if url in fetched_texts:
                up_rules = parse_lines(fetched_texts[url].splitlines())
                raw_rules.extend(up_rules)
                used_labels.append(short_source_label(url))

        # 3. Determine prior deduplication sets
        prior_names: list[str] = []
        prune_by_prior_suffix = False
        if cat.get("dedup_against_prior"):
            prior_names = list(built_rules.keys())
            prune_by_prior_suffix = True
        elif cat.get("dedup_against"):
            prior_names = [p for p in cat["dedup_against"] if p in built_rules]
            prune_by_prior_suffix = True

        prior_hosts: set[str] = set()
        prior_suffixes: set[str] = set()
        prior_other: set[tuple[str, str]] = set()
        for p_name in prior_names:
            prior_hosts.update(built_hosts[p_name])
            prior_suffixes.update(built_suffixes[p_name])
            prior_other.update(built_other[p_name])

        exclude_exact = {d.lower().strip(".") for d in cat.get("exclude_exact_domains", [])}
        exclude_sfx = {d.lower().strip(".") for d in cat.get("exclude_suffixes", [])}

        cleaned = compress_and_filter_rules(
            rules=raw_rules,
            exclude_exact_domains=exclude_exact,
            exclude_suffixes=exclude_sfx,
            prior_hosts=prior_hosts,
            prior_suffixes=prior_suffixes,
            prior_other=prior_other,
            prune_by_prior_suffix=prune_by_prior_suffix,
        )

        min_rules = cat.get("min_rules", 1)
        if len(cleaned) < min_rules:
            print(
                f"[ERROR] Category '{name}' produced only {len(cleaned)} rules (expected >= {min_rules}). Aborting!",
                file=sys.stderr,
            )
            return 1

        built_rules[name] = cleaned
        built_hosts[name] = {v for t, v in cleaned if t == "HOST"}
        built_suffixes[name] = {v for t, v in cleaned if t == "HOST-SUFFIX"}
        built_other[name] = {(t, v) for t, v in cleaned if t not in ("HOST", "HOST-SUFFIX")}

        out_path = args.output_dir / cat["output"]
        rendered_outputs[out_path] = render_list_file(cat, cleaned, used_labels, today_str)
        print(f"  [BUILT] {cat['output']:<22} {len(raw_rules):>7,} raw -> {len(cleaned):>6,} clean rules")

    if args.dry_run:
        print("\n[*] Dry-run complete. No files written.")
        return 0

    args.output_dir.mkdir(parents=True, exist_ok=True)
    changed_count = 0
    for out_path, content in rendered_outputs.items():
        if out_path.exists():
            old_content = out_path.read_text(encoding="utf-8", errors="replace")
            # Ignore UPDATED date line when checking whether rules actually changed
            strip_date = lambda s: "\n".join(
                line for line in s.splitlines() if not line.startswith("# UPDATED:")
            )
            if strip_date(old_content) == strip_date(content):
                continue
        out_path.write_text(content, encoding="utf-8", newline="\n")
        changed_count += 1

    print(f"\n[+] Done! Updated {changed_count}/{len(rendered_outputs)} rule files in {args.output_dir}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
