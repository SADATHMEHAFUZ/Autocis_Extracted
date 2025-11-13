#!/usr/bin/env python3
"""
Post-process a raw extractor CSV into the exact format:
sn,Guideline,Command to Check,Expected Output

Usage:
    python postprocess_cis_csv.py raw_extracted.csv

Outputs:
    windows_clean.csv    -> cleaned rows matching guideline patterns
    failed_out.csv       -> rows we couldn't extract a Command to Check for
"""

import csv
import re
import sys
from pathlib import Path

if len(sys.argv) < 2:
    print("Usage: python postprocess_cis_csv.py raw_extracted.csv")
    sys.exit(1)

infile = Path(sys.argv[1])
if not infile.exists():
    print("Input file not found:", infile)
    sys.exit(2)

# Patterns
# 1) guideline pattern: Ensure 'X' is set to 'Y' (Y may contain commas / parentheses)
guideline_re = re.compile(r"Ensure\s+'([^']+)'\s+is\s+set\s+to\s+'([^']+)'", re.IGNORECASE)

# 2) parenthesized command inside text (captures entire parentheses content)
paren_cmd_re = re.compile(
    r'\(([^)]*(?:\bnet\b|net accounts|Select-String|Get-|reg\s|sc\s|icacls|Get-Net|wmic)[^)]*)\)',
    re.IGNORECASE
)

# 3) fallback command tokens to search anywhere
cmd_token_re = re.compile(r'\b(net accounts|net\b|Get-[A-Za-z0-9\-]+|Select-String|reg query|systemctl|chmod|chown)\b', re.IGNORECASE)

# normalize expected
def normalize_expected(raw):
    if not raw:
        return ""
    s = str(raw).strip().strip('.,;')
    # first numeric token
    m = re.search(r'([0-9]{1,5})', s)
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

# read input CSV — can be large; assume first two columns contain relevant text (as in your paste)
rows = []
with infile.open(newline='', encoding='utf-8') as f:
    reader = csv.reader(f)
    for r in reader:
        # join row so we don't lose columns if CSV had many columns
        rows.append(r)

clean_rows = []
failed_rows = []

sn = 0
for r in rows:
    # combine all fields into a single text blob to search
    text = " ".join([c for c in r if c]).strip()
    if not text:
        continue

    # Priority 1: guideline pattern (Ensure 'X' is set to 'Y')
    gm = guideline_re.search(text)
    guideline_text = ""
    expected_norm = ""
    cmd_guess = ""

    if gm:
        guideline_text = f"Ensure '{gm.group(1).strip()}' is set to '{gm.group(2).strip()}'"
        expected_norm = normalize_expected(gm.group(2).strip())

        # look for parenthesized command in the whole row text
        pm = paren_cmd_re.search(text)
        if pm:
            cmd_guess = pm.group(1).strip()
        else:
            # fallback: if text contains 'net accounts' or 'net accounts | Select-String ...' try to capture the phrase
            mca = re.search(r'(net accounts[^\n,]*)', text, re.IGNORECASE)
            if mca:
                cmd_guess = mca.group(1).strip()
            else:
                # fallback to any token location and extract some context around it
                mtoken = cmd_token_re.search(text)
                if mtoken:
                    # extract up to 120 chars around token
                    start = max(0, mtoken.start()-60)
                    end = min(len(text), mtoken.end()+120)
                    cmd_guess = text[start:end].strip()
                    # strip trailing punctuation
                    cmd_guess = cmd_guess.strip(" ,.;()[]")

    else:
        # not a simple Ensure 'X' is set .. try to capture lines that start with Ensure '...
        mensure = re.search(r"(Ensure\s+'[^']+)", text, re.IGNORECASE)
        if mensure:
            guideline_text = mensure.group(1).strip()
            # attempt to get quoted expected value (last quoted)
            quotes = re.findall(r"'([^']+)'", text)
            if quotes:
                expected_norm = normalize_expected(quotes[-1])
            # try to extract parenthesized command
            pm = paren_cmd_re.search(text)
            if pm:
                cmd_guess = pm.group(1).strip()
            else:
                mca = re.search(r'(net accounts[^\n,]*)', text, re.IGNORECASE)
                if mca:
                    cmd_guess = mca.group(1).strip()

    # if we found a guideline_text, consider this a candidate for the cleaned CSV
    if guideline_text:
        sn += 1
        clean_rows.append({
            'sn': str(sn),
            'Guideline': guideline_text,
            'Command to Check': cmd_guess,
            'Expected Output': expected_norm
        })
        # record for review if no command found
        if not cmd_guess:
            failed_rows.append({'sn': str(sn), 'Guideline': guideline_text, 'Command to Check': ''})
    else:
        # If nothing matched, ignore non-guideline lines (or optionally write to failed)
        # For traceability, write to failed as well (comment out if too noisy)
        # We'll add them in failed_rows with sn=0 so you can inspect
        failed_rows.append({'sn': '', 'Guideline': text[:200], 'Command to Check': ''})

# write windows_clean.csv
out_clean = infile.parent / "windows_clean.csv"
with out_clean.open('w', newline='', encoding='utf-8') as f:
    writer = csv.DictWriter(f, fieldnames=['sn','Guideline','Command to Check','Expected Output'])
    writer.writeheader()
    writer.writerows(clean_rows)

# write failed_out.csv
out_fail = infile.parent / "failed_out.csv"
with out_fail.open('w', newline='', encoding='utf-8') as f:
    writer = csv.DictWriter(f, fieldnames=['sn','Guideline','Command to Check'])
    writer.writeheader()
    writer.writerows(failed_rows)

print(f"Written {out_clean} ({len(clean_rows)} rows) and {out_fail} ({len(failed_rows)} rows).")
print("Open windows_clean.csv and review 'Command to Check' column; fill missing commands from failed_out.csv.")
