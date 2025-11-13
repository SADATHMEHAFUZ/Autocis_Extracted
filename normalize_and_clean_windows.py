#!/usr/bin/env python3
"""
normalize_and_clean_windows.py

Input: windows_filled.csv (sn,Guideline,Command to Check,Expected Output)
Output:
  - windows_final.csv   (cleaned, normalized, deduped)
  - windows_fix_report.txt (report of actions & rows needing manual review)

Usage:
  python normalize_and_clean_windows.py windows_filled.csv
"""
import csv, re, sys
from pathlib import Path

if len(sys.argv) < 2:
    print("Usage: python normalize_and_clean_windows.py windows_filled.csv")
    sys.exit(1)

inp = Path(sys.argv[1])
if not inp.exists():
    print("Input file not found:", inp); sys.exit(2)

# canonical mapping for expected output based on guideline keywords (lowercase substrings)
EXPECTED_MAP = {
    "enforce password history": None,   # keep numeric if present
    "maximum password age": None,
    "minimum password age": None,
    "minimum password length": None,
    "password must meet complexity": "Enabled",
    "relax minimum password length": "Disabled",  # CIS wording varies; adjust if needed
    "store passwords using reversible encryption": "Disabled",
    "guest account status": "Disabled",
    "account lockout duration": None,
    "don't display last signed-in": "Enabled",
    "dont display last signed-in": "Enabled",
    "interactive logon: do not require ctrl+alt+del": "Disabled",
    "digitally sign communications": "Enabled",
    "shares that can be accessed anonymously": "None",
    "restrictanonymous": None,
    "force strong key protection": None,
    "admin approval mode": "Enabled",
    # add more mappings as needed
}

num_re = re.compile(r'([0-9]{1,4})')
flag_re = re.compile(r'\b(enabled|disabled|enable|disable|true|false|none|no one)\b', re.IGNORECASE)

def canonicalize_expected(guideline, expected_raw):
    g = (guideline or "").lower()
    e = (expected_raw or "").strip()
    # If mapping gives explicit expected, use it (unless the row has a numeric explicit value)
    for k, v in EXPECTED_MAP.items():
        if k in g:
            # if expected_raw contains a clear number and v is None -> return number
            mnum = num_re.search(e)
            if mnum:
                return mnum.group(1)
            if v is not None:
                return v
            # else fallback to parse flags in the raw
            mflag = flag_re.search(e)
            if mflag:
                return mflag.group(1).capitalize() if mflag else ""
            return e

    # no mapping hit: try to extract a number first
    m = num_re.search(e)
    if m:
        return m.group(1)
    m2 = flag_re.search(e)
    if m2:
        v = m2.group(1).lower()
        if v.startswith("en"): return "Enabled"
        if v.startswith("dis"): return "Disabled"
        if v in ("none","no one"): return v.title()
        return v
    return e

# helper to detect non-guideline rows to remove
def is_non_guideline(guideline):
    if not guideline or len(guideline.strip()) < 8:
        return True
    low = guideline.lower()
    # remove rows that look like notes or "Ensure that the latest version..." etc
    if "ensure that the latest" in low or "download" in low or "admx/adml" in low or "note" in low:
        return True
    if low.strip().startswith("ensure that the latest"): return True
    # sometimes the extractor added broken lines — skip lines that are not 'Ensure' or start with an id like "1.1.1"
    if "ensure" not in low and not re.search(r'^\d+(\.\d+)+', guideline.strip()):
        return True
    return False

# read CSV robustly
rows = []
with inp.open(newline='', encoding='utf-8', errors='ignore') as f:
    reader = csv.DictReader(f)
    for i, r in enumerate(reader, start=1):
        # normalize keys
        guideline = (r.get("Guideline") or r.get("guideline") or "").strip()
        cmd = (r.get("Command to Check") or r.get("Command to check") or r.get("Command") or "").strip()
        expected = (r.get("Expected Output") or r.get("Expected") or "").strip()
        rows.append({"orig_index": i, "Guideline": guideline, "Command": cmd, "Expected": expected, "raw": r})

# process rows: canonicalize, dedupe (by guideline text)
final = []
seen = {}
removed = []
changes = []

for r in rows:
    g = r["Guideline"]
    if is_non_guideline(g):
        removed.append((r["orig_index"], g))
        continue
    cmd = r["Command"]
    expected_can = canonicalize_expected(g, r["Expected"])
    # dedupe by normalized guideline string (strip trailing page numbers / whitespace)
    g_norm = re.sub(r'[,\s]+[0-9]{1,4}\s*$', '', g).strip()
    # If guideline already seen:
    if g_norm in seen:
        prev = seen[g_norm]
        # prefer to keep the row that has a non-empty command
        if not prev["Command"] and cmd:
            # replace previous entry with current
            final.remove(prev)
            seen[g_norm] = {"Guideline": g_norm, "Command": cmd, "Expected": expected_can, "orig_index": r["orig_index"]}
            final.append(seen[g_norm])
            changes.append(("dedupe_replace", g_norm, prev["orig_index"], r["orig_index"]))
        else:
            # otherwise, keep prev as-is; if prev cmd empty and current also empty, no change
            changes.append(("dedupe_keep", g_norm, prev["orig_index"], r["orig_index"]))
    else:
        rec = {"Guideline": g_norm, "Command": cmd, "Expected": expected_can, "orig_index": r["orig_index"]}
        final.append(rec)
        seen[g_norm] = rec

# reorder and assign sn
final_sorted = final  # keep original order as much as possible
out_rows = []
sn = 0
for rec in final_sorted:
    sn += 1
    out_rows.append({
        "sn": str(sn),
        "Guideline": rec["Guideline"],
        "Command to Check": rec["Command"],
        "Expected Output": rec["Expected"]
    })

# write outputs
out_final = inp.parent / "windows_final.csv"
report = inp.parent / "windows_fix_report.txt"

with out_final.open("w", newline='', encoding='utf-8') as f:
    fieldnames = ['sn','Guideline','Command to Check','Expected Output']
    writer = csv.DictWriter(f, fieldnames=fieldnames)
    writer.writeheader()
    for r in out_rows:
        writer.writerow(r)

with report.open("w", encoding='utf-8') as f:
    f.write("normalize_and_clean_windows.py report\n\n")
    f.write(f"Input file: {inp}\n")
    f.write(f"Total input lines processed: {len(rows)}\n")
    f.write(f"Kept rows (final): {len(out_rows)}\n")
    f.write(f"Removed non-guideline rows: {len(removed)}\n\n")
    if removed:
        f.write("Removed rows (index, sample text):\n")
        for idx, txt in removed[:80]:
            f.write(f" - {idx}: {txt[:180].replace('\\n',' ')}\n")
    if changes:
        f.write("\nDeduplication actions:\n")
        for ch in changes[:200]:
            f.write(str(ch) + "\n")
    # list rows needing manual review (empty command or empty expected)
    f.write("\nRows needing manual review (empty Command or empty Expected):\n")
    for r in out_rows:
        if (not r["Command to Check"]) or (not r["Expected Output"]):
            f.write(f" sn {r['sn']}: Expected='{r['Expected Output']}' Command='{r['Command to Check']}' Guideline='{r['Guideline'][:160]}'\n")

print("Wrote cleaned CSV:", out_final)
print("Wrote report:", report)
print("Open windows_final.csv and windows_fix_report.txt and inspect rows flagged for manual review.")
