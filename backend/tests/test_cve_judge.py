import json
from pathlib import Path
from drishti.engines.tech_cve import (
    compare_ubuntu_rev,
    detect_technologies,
    judge_cve_applicability,
    parse_openssh_banner,
)

CACHE_DIR = Path(__file__).resolve().parents[2] / "data" / "cache"


def test_ubuntu_openssh_backport_suppressed():
    parsed = parse_openssh_banner("SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.10")
    assert parsed is not None
    assert parsed["upstream_version"] == "8.9p1"
    assert parsed["distro"] == "ubuntu"
    assert parsed["distro_pkg_rev"] == "3ubuntu0.10"
    assert compare_ubuntu_rev("3ubuntu0.10", "3ubuntu0.6") > 0

    tracker = json.loads((CACHE_DIR / "ubuntu_tracker_seed.json").read_text(encoding="utf-8"))
    cves = {c["id"]: c for c in json.loads((CACHE_DIR / "cve_seed.json").read_text(encoding="utf-8"))}

    res = judge_cve_applicability(
        {**parsed, "confidence": 0.95},
        {**cves["CVE-2024-6387"], "kev": False},
        tracker_data=tracker,
        observed_modules=set(),
    )
    assert res["verdict"] == "Not applicable"
    assert res["signals"]["backport_status"] == "fixed_in_distro"
    assert "USN-6859-1" in res["rationale"]


def test_apache_kev_retained_and_mod_proxy_downgraded():
    techs = detect_technologies({
        "fqdn": "legacy.demobank.test",
        "http_meta": {"headers": {"server": "Apache/2.4.49 (Unix)"}, "scripts": []},
        "ports": [],
    })
    assert len(techs) == 1
    assert techs[0]["product"] == "http_server"
    assert techs[0]["upstream_version"] == "2.4.49"

    cves = {c["id"]: c for c in json.loads((CACHE_DIR / "cve_seed.json").read_text(encoding="utf-8"))}
    kev_res = judge_cve_applicability(techs[0], {**cves["CVE-2021-41773"], "kev": True}, {}, set())
    assert kev_res["verdict"] == "Applicable"

    proxy_res = judge_cve_applicability(techs[0], {**cves["CVE-2021-40438"], "kev": True}, {}, set())
    assert proxy_res["verdict"] == "Unlikely"
