#!/usr/bin/env python3
"""
finalize_windows_csv.py

Usage:
    python finalize_windows_csv.py windows_filled.csv

Outputs:
    - windows_ready.csv  (cleaned, deduped, normalized — ready for AutoCIS Guard)
    - windows_review.csv (rows needing manual review)
"""
import csv, re, sys
from pathlib import Path

if len(sys.argv) < 2:
    print("Usage: python finalize_windows_csv.py windows_filled.csv")
    sys.exit(1)

inp = Path(sys.argv[1])
if not inp.exists():
    print("Input not found:", inp); sys.exit(2)

# tokens that indicate a valid command fragment
CMD_TOKENS = ["net accounts", "select-string", "get-localuser", "get-itemproperty",
              "reg query", "auditpol", "get-", "sc ", "icacls", "netsh", "wmic", "powershell", "Get-LocalUser"]

# expected overrides by keyword in guideline (lowercase)
EXPECTED_OVERRIDES = {
    "enforce password history": None,   # keep numeric if present
    "maximum password age": None,
    "minimum password age": None,
    "minimum password length": None,
    "password must meet complexity": "Enabled",
    "relax minimum password length": "Disabled",
    "store passwords using reversible encryption": "Disabled",
    "guest account status": "Disabled",
    "account lockout duration": None,
    "account lockout threshold": None,
    "don't display last signed-in": "Enabled",
    "dont display last signed-in": "Enabled",
    "interactive logon: do not require ctrl+alt+del": "Disabled",
    "digitally sign communications": "Enabled",
    "shares that can be accessed anonymously": "None",
    "force strong key protection": None,
    "admin approval mode": "Enabled",
    "audit: force audit policy": "Enabled",
    # add more overrides as needed
}

num_re = re.compile(r'([0-9]{1,4})')
flag_re = re.compile(r'\b(enabled|disabled|enable|disable|true|false|none|no one)\b', re.IGNORECASE)

def pick_best_command(cmd_cell):
    """
    If cmd_cell contains multiple fragments (joined by '||' or commas), pick the fragment that looks like a real command.
    """
    if not cmd_cell:
        return ""
    # split on common separators
    fragments = re.split(r'\s*\|\|\s*|,\s*(?=[^\s])|\s*;\s*', cmd_cell)
    fragments = [f.strip() for f in fragments if f and f.strip()!='']
    # prefer fragments containing known tokens
    for f in fragments:
        lf = f.lower()
        for t in CMD_TOKENS:
            if t in lf:
                return f
    # fallback: prefer fragments that have parentheses or backslashes (registry) or pipes
    for f in fragments:
        if "(" in f or "\\" in f or "|" in f or "reg " in f.lower():
            return f
    # else return first fragment
    return fragments[0] if fragments else cmd_cell.strip()

def canonical_expected(guideline, expected_raw):
    g = (guideline or "").lower()
    e = (expected_raw or "").strip()
    # override by mapping keys
    for k, v in EXPECTED_OVERRIDES.items():
        if k in g:
            # if override is None -> we prefer numeric from e
            if v is None:
                m = num_re.search(e)
                if m:
                    return m.group(1)
                # fallback to flags
                mf = flag_re.search(e)
                if mf:
                    return normalize_flag(mf.group(1))
                return ""
            else:
                return v
    # no override: try to extract number
    m = num_re.search(e)
    if m:
        return m.group(1)
    mf = flag_re.search(e)
    if mf:
        return normalize_flag(mf.group(1))
    return e

def normalize_flag(s):
    s = s.lower()
    if s.startswith("en"):
        return "Enabled"
    if s.startswith("dis"):
        return "Disabled"
    if s in ("none","no one"):
        return s.title()
    if s == "true":
        return "True"
    if s == "false":
        return "False"
    return s

def looks_non_guideline(g):
    if not g or len(g.strip())<8:
        return True
    low = g.lower()
    # remove commentary / notes / admx lines
    if "ensure that the latest" in low or "download" in low or "admx" in low or "adml" in low or "note" in low:
        return True
    # rows that are clearly fragments of sentences (do not start with a numeric id or "Ensure")
    if not re.search(r'^\d+(\.\d+)*\s*\(L\d\)', g) and "ensure" not in low and not re.search(r"^ensure\b", low):
        # but allow common patterns like "Interactive logon" etc if they contain "ensure" somewhere
        # otherwise treat as non-guideline
        return True
    return False

# Read input
rows = []
with inp.open(newline='', encoding='utf-8', errors='ignore') as f:
    # try to detect header; fallback to positional
    reader = csv.DictReader(f)
    for r in reader:
        # unify keys
        guideline = (r.get("Guideline") or r.get("guideline") or "").strip()
        cmd = (r.get("Command to Check") or r.get("Command") or r.get("Command to check") or "").strip()
        expected = (r.get("Expected Output") or r.get("Expected") or "").strip()
        rows.append({"Guideline": guideline, "Command": cmd, "Expected": expected, "raw": r})

# Filter & normalize & dedupe
seen = {}
final = []
review = []

for r in rows:
    g = r["Guideline"].strip()
    if looks_non_guideline(g):
        # collect as review (so you can inspect and salvage if needed)
        review.append({**r, "reason": "non-guideline-like"})
        continue
    cmd_raw = r["Command"].strip()
    cmd_best = pick_best_command(cmd_raw)
    expected_norm = canonical_expected(g, r["Expected"])
    # If command is empty, mark for review but keep row (we will still add to review list)
    if not cmd_best:
        review.append({**r, "reason": "missing command", "Expected_norm": expected_norm})
    # normalize guideline key for dedupe (strip trailing page numbers and extra whitespace)
    gnorm = re.sub(r'[,\s]+[0-9]{1,4}\s*$', '', g).strip()
    # dedupe: keep first with a command; if duplicate found and existing has empty command, replace
    if gnorm in seen:
        idx = seen[gnorm]
        existing = final[idx]
        # if existing has empty command and this has command, replace it
        if (not existing["Command to Check"]) and cmd_best:
            final[idx] = {"Guideline": gnorm, "Command to Check": cmd_best, "Expected Output": expected_norm}
        else:
            # otherwise keep existing; but if both empty, record review
            if not existing["Command to Check"] and not cmd_best:
                review.append({**r, "reason": "duplicate-missing-command", "Expected_norm": expected_norm})
        continue
    # accept row
    final.append({"Guideline": gnorm, "Command to Check": cmd_best, "Expected Output": expected_norm})
    seen[gnorm] = len(final)-1

# After initial pass, flag rows where Expected Output looks suspicious (e.g., small int for boolean guidlines)
suspicious = []
for i, rec in enumerate(final):
    guid = rec["Guideline"].lower()
    expected = rec["Expected Output"]
    # if guideline indicates boolean but expected is numeric, flag
    if any(k in guid for k in ("don't display last", "interactive logon: do not require", "guest account", "password must meet complexity", "digitally sign")):
        # expected should be Enabled/Disabled or None
        if expected.isdigit():
            suspicious.append((i, rec))
            review.append({**rec, "reason": "expected-is-numeric-but-guideline-looks-boolean"})
    # other heuristic: empty command
    if not rec["Command to Check"]:
        review.append({**rec, "reason": "no command assigned"})

# write outputs
out_ready = inp.parent / "windows_ready.csv"
out_review = inp.parent / "windows_review.csv"

with out_ready.open("w", newline='', encoding='utf-8') as f:
    w = csv.writer(f)
    w.writerow(["sn","Guideline","Command to Check","Expected Output"])
    for i, rec in enumerate(final, start=1):
        w.writerow([i, rec["Guideline"], rec["Command to Check"], rec["Expected Output"]])

with out_review.open("w", newline='', encoding='utf-8') as f:
    fieldnames = ["orig_Guideline","Command","Expected","reason"]
    writer = csv.writer(f)
    writer.writerow(fieldnames)
    # include review entries collected earlier + suspicious flagged rows
    for rv in review:
        reason = rv.get("reason","check")
        g = rv.get("Guideline") or rv.get("guideline") or rv.get("orig") or ""
        cmd = rv.get("Command") or rv.get("Command to Check") or ""
        exp = rv.get("Expected") or rv.get("Expected_norm") or ""
        writer.writerow([g, cmd, exp, reason])
    for idx, rec in suspicious:
        writer.writerow([rec["Guideline"], rec["Command to Check"], rec["Expected Output"], "suspicious_expected_numeric_for_boolean"])

print(f"Wrote cleaned file: {out_ready} ({len(final)} rows)")
print(f"Wrote review file: {out_review} ({sum(1 for _ in open(out_review)) - 1} rows)")
print("Open windows_review.csv and fix missing/ambiguous rows, then rename windows_ready.csv → windows.csv for your app.")
