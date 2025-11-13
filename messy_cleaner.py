#!/usr/bin/env python3
"""
extract_password_rules_from_messy.py

Scan a messy CSV/text file and extract a small set of common Windows CIS password
rules into a clean CSV with columns:
  sn,Guideline,Command to Check,Expected Output

Usage:
  python extract_password_rules_from_messy.py messy.csv

Outputs:
  windows_clean.csv
  failed_out.csv
"""

import csv, re, sys
from pathlib import Path

if len(sys.argv) < 2:
    print("Usage: python extract_password_rules_from_messy.py messy.csv")
    sys.exit(1)

infile = Path(sys.argv[1])
if not infile.exists():
    print("Input file not found:", infile)
    sys.exit(2)

text_lines = []
# read the CSV as raw lines (safer because messy CSV may have many columns)
with infile.open('r', encoding='utf-8', errors='ignore') as f:
    for raw in f:
        text_lines.append(raw.rstrip('\n'))

# join to a single blob to search context across columns
blob = "\n".join(text_lines)

# Lowercase helper
low_blob = blob.lower()

# RULES we specifically want to extract (keywords mapped to the command templates and expected heuristics)
# The 'command' entry is the desired "Command to Check" value for your app.
RULE_MAP = [
    # key phrase substring, command template, expected default if not found in text
    ("enforce password history", "net accounts", None),  # expected will be numeric from text (e.g., 24)
    ("maximum password age", '(net accounts | Select-String "Maximum password age").ToString().Split(":")[1].Trim() | ForEach-Object { [int]$_ }', None),
    ("minimum password age", '(net accounts | Select-String "Minimum password age").ToString().Split(":")[1].Trim() | ForEach-Object { [int]$_ }', None),
    ("minimum password length", '(net accounts | Select-String "Minimum password length").ToString().Split(":")[1].Trim() | ForEach-Object { [int]$_ }', None),
    ("password must meet complexity requirements", "net accounts", "Enabled"),
    ("relax minimum password length limits", "net accounts", "Disabled"),
    ("store passwords using reversible encryption", "net accounts", "Disabled"),
]

# helper extractors
num_re = re.compile(r'([0-9]{1,4})')
quoted_re = re.compile(r"'([^']+)'")
# search for parenthesized command like (net accounts | Select-String "Maximum password age")...
paren_cmd_re = re.compile(r'\(([^)]*(?:net accounts|net\b|select-string|get-|reg\s|sc\s|icacls)[^)]*)\)', re.IGNORECASE)

def normalize_expected(raw):
    if not raw:
        return ""
    s = str(raw).strip().strip('.,;')
    m = num_re.search(s)
    if m:
        return m.group(1)
    m2 = re.search(r'\b(enabled|disabled|enable|disable|true|false)\b', s, re.IGNORECASE)
    if m2:
        v = m2.group(1).lower()
        if v in ('enabled','enable'):
            return "Enabled"
        if v in ('disabled','disable'):
            return "Disabled"
        if v == 'true':
            return "True"
        if v == 'false':
            return "False"
    return s

# Build results
clean_rows = []
failed_rows = []

sn = 0

for key, cmd_template, default_expected in RULE_MAP:
    # find a match in blob
    if key in low_blob:
        # find earliest occurrence zone (extract surrounding context lines to look for numbers/commands)
        idx = low_blob.find(key)
        start = max(0, idx - 300)
        end = min(len(blob), idx + 300)
        context = blob[start:end]

        # Guideline: try to reconstruct a human-friendly guideline string.
        # Look for pattern Ensure 'X' is set to 'Y' near the found position
        gmatch = re.search(r"Ensure\s+'([^']+)'\s+is\s+set\s+to\s+'([^']+)'", context, re.IGNORECASE)
        if gmatch:
            guideline = f"Ensure '{gmatch.group(1).strip()}' is set to '{gmatch.group(2).strip()}'"
            expected_raw = gmatch.group(2).strip()
            expected = normalize_expected(expected_raw)
        else:
            # fallback guideline: capitalize key phrase
            guideline = "Ensure '" + key.capitalize() + "'"
            # attempt to pull a quoted expected value within nearby context
            q = quoted_re.findall(context)
            expected = normalize_expected(q[-1]) if q else (default_expected or "")

        # Command detection: prefer an explicit parenthesized pipeline if present
        p = paren_cmd_re.search(context)
        if p:
            command_to_check = p.group(1).strip()
        else:
            # fallback to the known template or 'net accounts' if key looks password-y
            command_to_check = cmd_template or ""
            # if the template is None and 'net accounts' in context, use it
            if not command_to_check and re.search(r'\bnet accounts\b', context, re.IGNORECASE):
                command_to_check = 'net accounts'

        # If still empty and we have a default, use 'net accounts'
        if not command_to_check:
            command_to_check = cmd_template or ""

        sn += 1
        clean_rows.append({
            "sn": str(sn),
            "Guideline": guideline,
            "Command to Check": command_to_check,
            "Expected Output": expected
        })
    else:
        # not found — add to failed so you can inspect later if you want
        failed_rows.append({
            "sn": "",
            "Guideline": f"Not found: {key}",
            "Command to Check": ""
        })

# write output CSV
out_clean = infile.parent / "windows_clean.csv"
with out_clean.open('w', newline='', encoding='utf-8') as f:
    w = csv.DictWriter(f, fieldnames=['sn','Guideline','Command to Check','Expected Output'])
    w.writeheader()
    w.writerows(clean_rows)

out_fail = infile.parent / "failed_out.csv"
with out_fail.open('w', newline='', encoding='utf-8') as f:
    w = csv.DictWriter(f, fieldnames=['sn','Guideline','Command to Check'])
    w.writeheader()
    w.writerows(failed_rows)

print("Done.")
print("windows_clean.csv rows:", len(clean_rows))
print("failed_out.csv rows:", len(failed_rows))
print("Open windows_clean.csv to verify extracted rules.")
