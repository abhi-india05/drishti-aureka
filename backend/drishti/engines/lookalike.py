"""Lookalike-domain permutation & offline CT/DNS evidence matcher (Work Package G / I-10).

Security invariants:
* Strictly offline / authorized fixture evidence only (never queries or interacts
  with unauthorized external domains, never attempts domain registration or takeover).
* Excludes the organization's own authorized scope domains to prevent false positives.
* Every detected lookalike includes similarity score, permutation classification,
  CT/DNS evidence, and calibrated confidence.
"""

from __future__ import annotations

import json
import re
from difflib import SequenceMatcher
from pathlib import Path

_HOMOGLYPHS: dict[str, tuple[str, ...]] = {
    "o": ("0",),
    "l": ("1", "i"),
    "i": ("1", "l"),
    "e": ("3",),
    "a": ("4",),
    "s": ("5",),
    "m": ("rn",),
}

_BANKING_KEYWORDS = ("login", "secure", "verify", "offers", "kyc", "upi", "netbanking", "pay", "portal")
_ALT_TLDS = ("com", "in", "co.in", "net", "org", "online", "external.test", "other.test", "example.test")


def _split_domain(domain: str) -> tuple[str, str]:
    clean = domain.strip().lower().rstrip(".")
    parts = clean.split(".", 1)
    if len(parts) == 2:
        return parts[0], parts[1]
    return clean, ""


def generate_domain_permutations(base_domain: str, *, max_candidates: int = 250) -> dict[str, str]:
    """Generates deterministic domain permutations mapped to permutation_type.
    Covers homoglyphs, omissions, transpositions, hyphenation, banking-keyword combos, and TLD swaps.
    """
    sld, tld = _split_domain(base_domain)
    if not sld:
        return {}

    perms: dict[str, str] = {}
    base_clean = base_domain.strip().lower().rstrip(".")

    def _add(cand: str, kind: str) -> None:
        c = cand.strip().lower().rstrip(".")
        if c and c != base_clean and len(perms) < max_candidates and c not in perms:
            perms[c] = kind

    # 1. Character homoglyphs / confusables
    for idx, ch in enumerate(sld):
        for repl in _HOMOGLYPHS.get(ch, ()):
            mutated = sld[:idx] + repl + sld[idx + 1 :]
            if tld:
                _add(f"{mutated}.{tld}", "homoglyph")

    # 2. Single-character omissions
    if len(sld) > 3:
        for idx in range(len(sld)):
            mutated = sld[:idx] + sld[idx + 1 :]
            if tld:
                _add(f"{mutated}.{tld}", "omission")

    # 3. Adjacent character transpositions
    for idx in range(len(sld) - 1):
        if sld[idx] != sld[idx + 1]:
            mutated = sld[:idx] + sld[idx + 1] + sld[idx] + sld[idx + 2 :]
            if tld:
                _add(f"{mutated}.{tld}", "transposition")

    # 4. Hyphenation splits (e.g., demo-bank.test)
    if len(sld) >= 6:
        mid = len(sld) // 2
        if tld:
            _add(f"{sld[:mid]}-{sld[mid:]}.{tld}", "hyphenation")

    # 5. TLD swaps
    for alt_tld in _ALT_TLDS:
        if alt_tld != tld:
            _add(f"{sld}.{alt_tld}", "tld_swap")

    # 6. Banking-keyword combos (e.g., demobank-login.example.test, secure-demobank-verify.other.test)
    for kw in _BANKING_KEYWORDS:
        if tld:
            _add(f"{sld}-{kw}.{tld}", "keyword_combo")
            _add(f"{kw}-{sld}.{tld}", "keyword_combo")
        for alt_tld in ("example.test", "external.test", "other.test", "com"):
            _add(f"{sld}-{kw}.{alt_tld}", "keyword_combo")
            _add(f"secure-{sld}-{kw}.{alt_tld}", "keyword_combo")

    return perms


def _normalize_confusables(text: str) -> str:
    return (
        text.lower()
        .replace("0", "o")
        .replace("1", "l")
        .replace("3", "e")
        .replace("4", "a")
        .replace("5", "s")
        .replace("rn", "m")
    )


def compute_domain_similarity(base_domain: str, candidate_fqdn: str) -> tuple[float, str]:
    """Computes deterministic similarity (0.0..1.0) and inferred permutation_type."""
    base_sld, base_tld = _split_domain(base_domain)
    cand_clean = candidate_fqdn.strip().lower().rstrip(".")
    cand_label = cand_clean.split(".", 1)[0]

    raw_ratio = SequenceMatcher(None, base_sld, cand_label).ratio()
    norm_ratio = SequenceMatcher(None, _normalize_confusables(base_sld), _normalize_confusables(cand_label)).ratio()

    if base_sld in cand_label and cand_label != base_sld:
        # Brand token embedded inside phishing-like hostname (e.g., secure-demobank-verify)
        tokens = [t for t in re.split(r"[-._]+", cand_label) if t]
        kw_bonus = 0.12 if any(t in _BANKING_KEYWORDS for t in tokens) else 0.0
        sim = min(0.97, max(raw_ratio, 0.78 + kw_bonus))
        return round(sim, 4), "keyword_combo"

    if norm_ratio >= 0.99 and cand_label != base_sld:
        return round(min(0.98, max(0.90, raw_ratio + 0.10)), 4), "homoglyph"

    if cand_label == base_sld and cand_clean != base_domain.lower():
        return 0.95, "tld_swap"

    if abs(len(cand_label) - len(base_sld)) == 1 and raw_ratio >= 0.80:
        kind = "omission" if len(cand_label) < len(base_sld) else "insertion"
        return round(raw_ratio, 4), kind

    if sorted(cand_label) == sorted(base_sld) and cand_label != base_sld:
        return round(max(0.85, raw_ratio), 4), "transposition"

    return round(max(raw_ratio, norm_ratio * 0.95), 4), "lexical_similar"


def load_offline_lookalike_records(cache_dir: Path) -> list[dict]:
    path = cache_dir / "lookalike_ct_seed.json"
    if not path.exists():
        return []
    data = json.loads(path.read_text(encoding="utf-8"))
    return list(data.get("records", []))


def detect_lookalike_domains(
    base_domains: list[str],
    authorized_domains: list[str],
    offline_records: list[dict],
    *,
    min_similarity: float = 0.65,
) -> list[dict]:
    """Matches generated permutations and high-similarity CT/DNS records against offline evidence.

    False-positive controls:
    * Excludes all authorized_domains and subdomains of authorized_domains.
    * Rejects candidates below min_similarity unless exact permutation match.
    * Caps confidence when neither CT nor DNS evidence is present.
    """
    auth_set = {d.strip().lower().lstrip(".").rstrip(".") for d in authorized_domains if d}
    matches: dict[str, dict] = {}

    for base in base_domains:
        base_clean = base.strip().lower().lstrip(".").rstrip(".")
        if not base_clean:
            continue
        perms = generate_domain_permutations(base_clean)

        for rec in offline_records:
            cand = str(rec.get("fqdn") or "").strip().lower().rstrip(".")
            if not cand:
                continue
            # Never flag organization's own authorized domains or subdomains
            if any(cand == ad or cand.endswith(f".{ad}") for ad in auth_set):
                continue

            sim, inferred_type = compute_domain_similarity(base_clean, cand)
            perm_type = perms.get(cand, inferred_type)
            is_exact_perm = cand in perms

            if not is_exact_perm and sim < min_similarity:
                continue

            ct_obs = bool(rec.get("ct_observed"))
            dns_ip = rec.get("dns_resolved_ip")
            brand_hit = bool(rec.get("brand_token_hit"))

            # Calibrated confidence from independent evidence families
            conf = 0.35 * sim
            if ct_obs:
                conf += 0.30
            if dns_ip:
                conf += 0.20
            if brand_hit:
                conf += 0.12
            if not ct_obs and not dns_ip:
                conf = min(0.45, conf)
            conf = round(min(0.97, max(0.20, conf)), 3)

            evidence = {
                "source": "offline_ct_dns_fixture",
                "ct_observed": ct_obs,
                "ct_issuer": rec.get("ct_issuer"),
                "ct_first_seen": rec.get("ct_first_seen"),
                "dns_resolved_ip": dns_ip,
                "page_title": rec.get("page_title"),
                "brand_token_hit": brand_hit,
                "exact_permutation_match": is_exact_perm,
                "similarity_score": sim,
            }

            if cand not in matches or conf > matches[cand]["confidence"]:
                matches[cand] = {
                    "base_domain": base_clean,
                    "candidate_fqdn": cand,
                    "permutation_type": perm_type,
                    "similarity_score": sim,
                    "source": "offline_ct_dns_fixture",
                    "ct_observed": ct_obs,
                    "dns_resolved_ip": dns_ip,
                    "evidence": evidence,
                    "confidence": conf,
                }

    return sorted(matches.values(), key=lambda x: (-x["confidence"], -x["similarity_score"], x["candidate_fqdn"]))
