"""Lookalike-domain permutation & offline CT/DNS evidence matcher (v1.1 WP9 / I-10)."""

from __future__ import annotations

import json
import re
from difflib import SequenceMatcher
from pathlib import Path

_HOMOGLYPHS: dict[str, tuple[str, ...]] = {
    "o": ("0",), "l": ("1", "i"), "i": ("1", "l"),
    "e": ("3",), "a": ("4",), "s": ("5",), "m": ("rn",),
}

_UNICODE_SKELETON = str.maketrans({
    "\u0430": "a", "\u0435": "e", "\u043e": "o", "\u0440": "p",
    "\u0441": "c", "\u0443": "y", "\u0445": "x", "\u0456": "i",
    "\u03bf": "o", "\u03b1": "a",
})

_BANKING_KEYWORDS = ("login", "secure", "verify", "offers", "kyc", "upi", "netbanking", "pay", "portal")
_ALT_TLDS = ("com", "in", "co.in", "net", "org", "online", "external.test", "other.test", "example.test")


def normalize_domain_idn(domain: str) -> dict | None:
    raw = str(domain or "").strip().rstrip(".")
    if not raw or len(raw) > 253:
        return None
    if any(ord(ch) < 0x21 or ord(ch) == 0x7F or ch in "/\\?#@ " for ch in raw):
        return None
    try:
        ascii_form = raw.lower().encode("idna").decode("ascii").lower()
        unicode_form = ascii_form.encode("ascii").decode("idna").lower()
    except (UnicodeError, ValueError):
        return None
    if not ascii_form or ".." in ascii_form:
        return None
    labels = ascii_form.split(".")
    if any(not lbl or len(lbl) > 63 or lbl.startswith("-") or lbl.endswith("-") for lbl in labels):
        return None
    has_punycode = any(lbl.startswith("xn--") for lbl in labels)
    is_idn = has_punycode or (unicode_form != ascii_form)
    return {"ascii": ascii_form, "unicode": unicode_form, "is_idn": is_idn, "has_punycode": has_punycode}


def _split_domain(domain: str) -> tuple[str, str]:
    clean = domain.strip().lower().rstrip(".")
    parts = clean.split(".", 1)
    return (parts[0], parts[1]) if len(parts) == 2 else (clean, "")


def generate_domain_permutations(base_domain: str, *, max_candidates: int = 250) -> dict[str, str]:
    norm = normalize_domain_idn(base_domain)
    if norm is None:
        return {}
    base_clean = norm["ascii"]
    sld, tld = _split_domain(base_clean)
    if not sld:
        return {}
    perms: dict[str, str] = {}

    def _add(cand: str, kind: str) -> None:
        c = cand.strip().lower().rstrip(".")
        if c and c != base_clean and len(perms) < max_candidates and c not in perms:
            perms[c] = kind

    for idx, ch in enumerate(sld):
        for repl in _HOMOGLYPHS.get(ch, ()):
            if tld:
                _add(f"{sld[:idx]}{repl}{sld[idx + 1:]}.{tld}", "homoglyph")
    if len(sld) > 3 and tld:
        for idx in range(len(sld)):
            _add(f"{sld[:idx]}{sld[idx + 1:]}.{tld}", "omission")
    if tld:
        for idx in range(len(sld) - 1):
            if sld[idx] != sld[idx + 1]:
                _add(f"{sld[:idx]}{sld[idx + 1]}{sld[idx]}{sld[idx + 2:]}.{tld}", "transposition")
    if len(sld) >= 6 and tld:
        mid = len(sld) // 2
        _add(f"{sld[:mid]}-{sld[mid:]}.{tld}", "hyphenation")
    for alt_tld in _ALT_TLDS:
        if alt_tld != tld:
            _add(f"{sld}.{alt_tld}", "tld_swap")
    for kw in _BANKING_KEYWORDS:
        if tld:
            _add(f"{sld}-{kw}.{tld}", "keyword_combo")
            _add(f"{kw}-{sld}.{tld}", "keyword_combo")
        for alt_tld in ("example.test", "external.test", "other.test", "com"):
            _add(f"{sld}-{kw}.{alt_tld}", "keyword_combo")
            _add(f"secure-{sld}-{kw}.{alt_tld}", "keyword_combo")
    return perms


def _normalize_confusables(text: str) -> str:
    skeleton = text.lower().translate(_UNICODE_SKELETON)
    return skeleton.replace("0", "o").replace("1", "l").replace("3", "e").replace("4", "a").replace("5", "s").replace("rn", "m")


def compute_domain_similarity(base_domain: str, candidate_fqdn: str) -> tuple[float, str]:
    base_norm = normalize_domain_idn(base_domain)
    cand_norm = normalize_domain_idn(candidate_fqdn)
    base_uni = base_norm["unicode"] if base_norm else base_domain.strip().lower().rstrip(".")
    cand_uni = cand_norm["unicode"] if cand_norm else candidate_fqdn.strip().lower().rstrip(".")

    base_sld, _ = _split_domain(base_uni)
    cand_label = cand_uni.split(".", 1)[0]

    raw_ratio = SequenceMatcher(None, base_sld, cand_label).ratio()
    norm_ratio = SequenceMatcher(None, _normalize_confusables(base_sld), _normalize_confusables(cand_label)).ratio()

    if cand_norm and cand_norm["is_idn"] and norm_ratio >= 0.95 and cand_label != base_sld:
        return round(min(0.99, max(0.93, norm_ratio)), 4), "idn_homograph"
    if base_sld in cand_label and cand_label != base_sld:
        tokens = [t for t in re.split(r"[-._]+", cand_label) if t]
        kw_bonus = 0.12 if any(t in _BANKING_KEYWORDS for t in tokens) else 0.0
        return round(min(0.97, max(raw_ratio, 0.78 + kw_bonus)), 4), "keyword_combo"
    if norm_ratio >= 0.99 and cand_label != base_sld:
        return round(min(0.98, max(0.90, raw_ratio + 0.10)), 4), "homoglyph"
    if cand_label == base_sld and cand_uni != base_uni:
        return 0.95, "tld_swap"
    if abs(len(cand_label) - len(base_sld)) == 1 and raw_ratio >= 0.80:
        return round(raw_ratio, 4), ("omission" if len(cand_label) < len(base_sld) else "insertion")
    if sorted(cand_label) == sorted(base_sld) and cand_label != base_sld:
        return round(max(0.85, raw_ratio), 4), "transposition"
    return round(max(raw_ratio, norm_ratio * 0.95), 4), "lexical_similar"


def load_offline_lookalike_records(cache_dir: Path) -> list[dict]:
    path = cache_dir / "lookalike_ct_seed.json"
    if not path.exists():
        return []
    return list((json.loads(path.read_text(encoding="utf-8"))).get("records", []))


def detect_lookalike_domains(
    base_domains: list[str],
    authorized_domains: list[str],
    offline_records: list[dict],
    *,
    min_similarity: float = 0.65,
) -> list[dict]:
    auth_ascii: set[str] = set()
    for d in authorized_domains:
        n = normalize_domain_idn(d.lstrip("."))
        if n:
            auth_ascii.add(n["ascii"])

    matches: dict[str, dict] = {}
    for base in base_domains:
        base_norm = normalize_domain_idn(base.lstrip("."))
        if base_norm is None:
            continue
        base_clean = base_norm["ascii"]
        perms = generate_domain_permutations(base_clean)

        for rec in offline_records:
            cand_norm = normalize_domain_idn(str(rec.get("fqdn") or "").strip())
            if cand_norm is None:
                continue
            cand_ascii = cand_norm["ascii"]
            if any(cand_ascii == ad or cand_ascii.endswith(f".{ad}") for ad in auth_ascii):
                continue

            sim, inferred_type = compute_domain_similarity(base_clean, cand_norm["unicode"])
            perm_type = perms.get(cand_ascii, inferred_type)
            is_exact_perm = cand_ascii in perms
            if not is_exact_perm and sim < min_similarity:
                continue

            ct_obs = bool(rec.get("ct_observed"))
            dns_ip = rec.get("dns_resolved_ip")
            brand_hit = bool(rec.get("brand_token_hit"))

            sim_component = round(0.35 * sim, 3)
            ct_component = 0.30 if ct_obs else 0.0
            dns_component = 0.20 if dns_ip else 0.0
            brand_component = 0.12 if brand_hit else 0.0
            idn_component = 0.08 if cand_norm["is_idn"] else 0.0
            capped = (not ct_obs and not dns_ip)
            heuristic_score = round(min(0.45 if capped else 0.97, max(0.20, sim_component + ct_component + dns_component + brand_component + idn_component)), 3)

            breakdown = {
                "similarity_component": sim_component,
                "ct_evidence_component": ct_component,
                "dns_resolution_component": dns_component,
                "brand_token_component": brand_component,
                "idn_homograph_component": idn_component,
                "unverified_evidence_cap_applied": capped,
                "score_type": "uncalibrated_heuristic",
                "explanation": "Additive heuristic score from lexical similarity and cached CT/DNS indicators; not a calibrated statistical probability.",
            }
            evidence = {
                "detection_mode": "offline_fixture",
                "source": "offline_ct_dns_fixture",
                "normalized_ascii": cand_ascii,
                "normalized_unicode": cand_norm["unicode"],
                "is_idn": cand_norm["is_idn"],
                "has_punycode": cand_norm["has_punycode"],
                "ct_observed": ct_obs,
                "ct_issuer": rec.get("ct_issuer"),
                "ct_first_seen": rec.get("ct_first_seen"),
                "dns_resolved_ip": dns_ip,
                "page_title": rec.get("page_title"),
                "brand_token_hit": brand_hit,
                "exact_permutation_match": is_exact_perm,
                "similarity_score": sim,
                "score_type": "uncalibrated_heuristic",
                "heuristic_breakdown": breakdown,
            }
            if cand_ascii not in matches or heuristic_score > matches[cand_ascii]["confidence"]:
                matches[cand_ascii] = {
                    "base_domain": base_clean,
                    "candidate_fqdn": cand_ascii,
                    "permutation_type": perm_type,
                    "similarity_score": sim,
                    "source": "offline_ct_dns_fixture",
                    "detection_mode": "offline_fixture",
                    "ct_observed": ct_obs,
                    "dns_resolved_ip": dns_ip,
                    "evidence": evidence,
                    "confidence": heuristic_score,
                    "heuristic_score": heuristic_score,
                    "score_type": "uncalibrated_heuristic",
                }
    return sorted(matches.values(), key=lambda x: (-x["confidence"], -x["similarity_score"], x["candidate_fqdn"]))
