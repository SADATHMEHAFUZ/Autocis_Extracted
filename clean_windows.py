# clean_windows_csv.py
# Usage: python clean_windows_csv.py windows_filled.csv
import csv, re, sys
from pathlib import Path

if len(sys.argv) < 2:
    print("Usage: python clean_windows_csv.py windows_filled.csv"); sys.exit(1)

inp = Path(sys.argv[1])
if not inp.exists():
    print("Input missing:", inp); sys.exit(2)

# heuristics
num_re = re.compile(r'([0-9]{1,5})')
flag_re = re.compile(r'\b(enabled|disabled|enable|disable|true|false|none|no one)\b', re.IGNORECASE)

# keywords to discard as narrative / notes
DISCARD_KEYWORDS = ['ensure that the latest', 'download', 'admx', 'adml', 'note', 'please ensure', 'assigned to specific administrative']

# helper to determine if a row is a guideline-like
def is_guideline(text):
    if not text or len(text.strip()) < 8: 
        return False
    t = text.lower()
    # guideline usually has "Ensure" or starts with numeric id like 1.1.1 (L1)
    if 'ensure' in t or re.search(r'^\d+(\.\d+)*\s*\(L\d\)', text):
        # filter out obvious narrative lines
        for k in DISCARD_KEYWORDS:
            if k in t:
                return False
        return True
    return False

def normalize_expected(guideline, expected):
    if not expected:
        # attempt to infer from guideline keywords
        g = (guideline or "").lower()
        if "dont display last" in g or "don't display last" in g:
            return "Enabled"
        if "guest account" in g:
            return "Disabled"
        if "password must meet complexity" in g:
            return "Enabled"
        return ""
    e = expected.strip()
    mnum = num_re.search(e)
    if mnum and not re.search(r'\b(enabled|disabled)\b', e, re.IGNORECASE):
        return mnum.group(1)
    mf = flag_re.search(e)
    if mf:
        v = mf.group(1).lower()
        if v.startswith('en'): return "Enabled"
        if v.startswith('dis'): return "Disabled"
        if v in ("none","no one"): return v.title()
        if v == 'true': return "True"
        if v == 'false': return "False"
    return e

def pick_command(cmdcell):
    if not cmdcell: return ""
    # split fragments by || or comma (but prefer pieces containing command tokens)
    parts = re.split(r'\s*\|\|\s*|,\s*(?=[^\s])|;\s*', cmdcell)
    parts = [p.strip() for p in parts if p.strip()]
    TOK = ['net accounts','select-string','get-localuser','get-itemproperty','reg query','auditpol','get-','sc ','icacls','netsh','wmic']
    for p in parts:
        lp = p.lower()
        for t in TOK:
            if t in lp:
                return p
    # fallback: return first non-empty fragment
    return parts[0] if parts else ""

# read
rows = []
with inp.open(newline='', encoding='utf-8', errors='ignore') as f:
    reader = csv.DictReader(f)
    for r in reader:
        guideline = (r.get('Guideline') or r.get('guideline') or '').strip()
        cmd = (r.get('Command to Check') or r.get('Command') or '').strip()
        expected = (r.get('Expected Output') or r.get('Expected') or '').strip()
        rows.append({'Guideline': guideline, 'Command': cmd, 'Expected': expected, 'raw': r})

# process
final = []
review = []
seen = {}
for r in rows:
    g = r['Guideline']
    if not is_guideline(g):
        review.append({**r, 'reason': 'non-guideline-like'})
        continue
    g_norm = re.sub(r'[,\s]+\d{1,4}\s*$', '', g).strip()
    cmd = pick_command(r['Command'])
    expected = normalize_expected(g, r['Expected'])
    # dedupe logic
    if g_norm in seen:
        idx = seen[g_norm]
        # prefer row with command
        if not final[idx]['Command to Check'] and cmd:
            final[idx] = {'Guideline': g_norm, 'Command to Check': cmd, 'Expected Output': expected}
        else:
            # duplicate without improvement -> add to review
            review.append({**r, 'reason': 'duplicate'})
        continue
    final.append({'Guideline': g_norm, 'Command to Check': cmd, 'Expected Output': expected})
    seen[g_norm] = len(final)-1
    # flag for review if command missing or expected empty
    if not cmd or not expected:
        review.append({**r, 'reason': 'missing_cmd' if not cmd else 'missing_expected'})

# write final CSV
out_final = inp.parent / 'windows_final.csv'
with out_final.open('w', newline='', encoding='utf-8') as f:
    w = csv.writer(f)
    w.writerow(['sn','Guideline','Command to Check','Expected Output'])
    for i, r in enumerate(final, start=1):
        w.writerow([i, r['Guideline'], r['Command to Check'], r['Expected Output']])

out_review = inp.parent / 'windows_review.csv'
with out_review.open('w', newline='', encoding='utf-8') as f:
    w = csv.writer(f)
    w.writerow(['Guideline','Command_raw','Expected_raw','reason'])
    for rv in review:
        w.writerow([rv['Guideline'], rv['Command'], rv['Expected'], rv.get('reason','')])

print("Wrote:", out_final, "and", out_review)
