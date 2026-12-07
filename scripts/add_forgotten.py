#!/usr/bin/env python3
"""Toggles the forgotten UAT asset in CoreDNS for the live Scan 1 vs Scan 2 diff demo."""
import sys
from pathlib import Path

ZONE = Path(__file__).resolve().parent.parent / "lab" / "coredns" / "db.demobank.test"
LINE = "uat-forgotten   IN A    172.28.0.20"

def main():
    action = sys.argv[1] if len(sys.argv) > 1 else "add"
    text = ZONE.read_text(encoding="utf-8")
    if action == "add":
        if LINE not in text:
            ZONE.write_text(text.rstrip() + "\n" + LINE + "\n", encoding="utf-8")
            print("Added uat-forgotten.demobank.test to CoreDNS zone (reloads in <=5s).")
        else:
            print("uat-forgotten already present.")
    elif action == "remove":
        lines = [ln for ln in text.splitlines() if ln.strip() != LINE.strip()]
        ZONE.write_text("\n".join(lines) + "\n", encoding="utf-8")
        print("Removed uat-forgotten.demobank.test from CoreDNS zone.")
    else:
        print("Usage: python scripts/add_forgotten.py [add|remove]")

if __name__ == "__main__":
    main()
