#!/usr/bin/env python3
"""
run_checks_parsed.py

Improved checker: runs PowerShell commands found in windows_final.csv,
parses outputs intelligently and compares to Expected Output.

Usage:
  python run_checks_parsed.py windows_final.csv

Outputs:
  - output.json  (detailed results)
  - failed_out.csv (rows failed or errored)
"""
import csv
import json
import subprocess
import sys
import re
from pathlib import Path

if len(sys.argv) < 2:
    print("Usage: python run_checks_parsed.py windows_final.csv")
    sys.exit(1)

inp = Path(sys.argv[1])
if not inp.exists():
    print("Input missing:", inp)
    sys.exit(2)

# ---------- helpers ----------
def run_powershell(cmd):
    proc = ['powershell', '-NoProfile', '-NonInteractive', '-Command', cmd]
    try:
        res = subprocess.run(proc, capture_output=True, text=True, timeout=120)
        out = (res.stdout or "") + (res.stderr or "")
        return res.returncode == 0, out.strip()
    except Exception as e:
        return False, str(e)

def normalize_net_value(val):
    """Normalize values coming from net accounts:
       - "None" -> 0
       - numeric strings -> int
       - keep other strings as-is
    """
    if val is None:
        return None
    v = str(val).strip()
    if v.lower() in ("none", "n/a", "not configured", "none."):
        return 0
    m = re.search(r'([0-9]+)', v)
    if m:
        return int(m.group(1))
    return v

def parse_net_accounts(output):
    data = {}
    for line in output.splitlines():
        if ':' in line:
            left, right = line.split(':', 1)
            key = left.strip().lower()
            val = right.strip()
            data[key] = val
    result = {}
    for k, v in data.items():
        if 'minimum password age' in k:
            result['Minimum password age'] = normalize_net_value(v)
        if 'maximum password age' in k:
            result['Maximum password age'] = normalize_net_value(v)
        if 'length of password history' in k:
            result['Password history'] = normalize_net_value(v)
        if 'lockout duration' in k:
            result['Lockout duration'] = normalize_net_value(v)
        if 'lockout threshold' in k:
            result['Lockout threshold'] = normalize_net_value(v)
    return result

def parse_reg_query(output):
    """Return an int if REG_DWORD matched, otherwise None"""
    m = re.search(r'REG_DWORD\s+0x([0-9a-fA-F]+)', output)
    if m:
        return int(m.group(1), 16)
    # fallback: decimal on same line
    m2 = re.search(r'\b([0-9]+)\b', output)
    if m2:
        return int(m2.group(1))
    return None

def parse_ps_prop(output, propname=None):
    """Parse PowerShell property block 'Name : Value' returning dict or a single prop"""
    d = {}
    for line in output.splitlines():
        if ':' in line:
            left, right = line.split(':', 1)
            d[left.strip().lower()] = right.strip()
    if propname:
        return d.get(propname.lower())
    return d

def bool_from_value(val):
    """Map various val types to 'Enabled'/'Disabled' where appropriate"""
    if val is None:
        return None
    if isinstance(val, int):
        return 'Enabled' if val != 0 else 'Disabled'
    s = str(val).strip().lower()
    if s in ('true','1','yes','enabled','on'):
        return 'Enabled'
    if s in ('false','0','no','disabled','off'):
        return 'Disabled'
    return None

def expected_is_bool(expected):
    if not expected:
        return False
    low = str(expected).strip().lower()
    return low in ('enabled','disabled','true','false','yes','no')

def compare_values(expected, actual_parsed, raw_output):
    """
    expected: string from CSV
    actual_parsed: parsed value (number, "Enabled"/"Disabled", string, dict, or None)
    raw_output: full command output
    returns (status, reason)
    """
    if not expected:
        return "Unknown", "No expected value provided"

    exp = str(expected).strip()

    # numeric expected
    if re.fullmatch(r'\d+', exp):
        exp_num = int(exp)
        # if parsed is dict, search for numeric values
        if isinstance(actual_parsed, dict):
            for v in actual_parsed.values():
                if v is None:
                    continue
                if isinstance(v, int) and v == exp_num:
                    return "Pass", f"Numeric match ({v})"
                m = re.search(r'([0-9]+)', str(v))
                if m and int(m.group(1)) == exp_num:
                    return "Pass", f"Numeric match ({m.group(1)})"
            return "Fail", f"Numeric expected {exp_num} not found in parsed dict"
        if isinstance(actual_parsed, int):
            return ("Pass", f"Numeric match ({actual_parsed})") if actual_parsed == exp_num else ("Fail", f"Numeric mismatch (got {actual_parsed})")
        # fallback: search raw output
        if re.search(r'\b' + re.escape(exp) + r'\b', raw_output):
            return "Pass", f"Found numeric {exp} in raw output"
        return "Fail", f"Expected numeric {exp} not found (raw output checked)"

    # boolean expected
    if expected_is_bool(exp):
        mapped = None
        # if parsed is dict, look for boolean-like values
        if isinstance(actual_parsed, dict):
            for v in actual_parsed.values():
                mapped = bool_from_value(v)
                if mapped:
                    break
        elif isinstance(actual_parsed, int):
            mapped = bool_from_value(actual_parsed)
        else:
            mapped = bool_from_value(actual_parsed)
        if mapped:
            return ("Pass", f"Boolean match ({mapped})") if mapped.lower() == exp.lower() else ("Fail", f"Boolean mismatch (got {mapped})")
        # fallback to raw search
        if exp.lower() in raw_output.lower():
            return "Pass", "Found expected text in raw output"
        return "Fail", "Boolean expected not matched"

    # fallback string contains
    if exp.lower() in raw_output.lower():
        return "Pass", "String expected found in output"
    return "Fail", "Expected text not present in output"

# ---------- run through rows ----------
results = []
failed = []

with inp.open(newline='', encoding='utf-8') as f:
    reader = csv.DictReader(f)
    for i, r in enumerate(reader, start=1):
        guideline = (r.get('Guideline') or r.get('guideline') or '').strip()
        cmd = (r.get('Command to Check') or r.get('Command') or '').strip()
        expected = (r.get('Expected Output') or r.get('Expected') or '').strip()

        if not cmd:
            failed.append({'sn': i, 'Guideline': guideline, 'Command': '', 'Expected': expected, 'Status': 'Error', 'Reason': 'No command'})
            results.append({'sn': i, 'Guideline': guideline, 'Command': '', 'Expected': expected, 'ActualOutput': '', 'Parsed': None, 'Status': 'Error', 'Note': 'No command'})
            continue

        ok, out = run_powershell(cmd)
        parsed = None

        # heuristic parsing based on command tokens
        lcmd = cmd.lower()
        try:
            if 'net accounts' in lcmd:
                parsed = parse_net_accounts(out)
            elif lcmd.strip().startswith('reg query') or 'reg query' in lcmd:
                parsed = parse_reg_query(out)
            elif 'get-localuser' in lcmd:
                # try to extract True/False or Enabled prop
                m = re.search(r'\b(True|False)\b', out, re.IGNORECASE)
                if m:
                    parsed = m.group(1)
                else:
                    parsed = parse_ps_prop(out).get('enabled') if isinstance(parse_ps_prop(out), dict) else None
            elif 'get-itemproperty' in lcmd:
                mname = re.search(r'-Name\s+"([^"]+)"', cmd)
                prop = mname.group(1) if mname else None
                parsed = parse_ps_prop(out, propname=prop) if out else None
            elif 'auditpol' in lcmd:
                # auditpol often requires admin: return raw output for manual inspection
                parsed = out
            else:
                psd = parse_ps_prop(out)
                if psd:
                    parsed = psd
                else:
                    m = re.search(r'REG_DWORD\s+0x([0-9a-fA-F]+)', out)
                    if m:
                        parsed = int(m.group(1), 16)
                    else:
                        parsed = out
        except Exception as e:
            ok = False
            out = out + "\n[parser error] " + str(e)

        if not ok:
            if 'privilege' in out.lower() or 'required privilege' in out.lower():
                status = 'Error'
                reason = 'Permission error - run as Administrator'
            else:
                status = 'Error'
                reason = out[:200]
            failed.append({'sn': i, 'Guideline': guideline, 'Command': cmd, 'Expected': expected, 'Status': status, 'Reason': reason})
            results.append({'sn': i, 'Guideline': guideline, 'Command': cmd, 'Expected': expected, 'ActualOutput': out, 'Parsed': parsed, 'Status': status, 'Note': reason})
            continue

        status, reason = compare_values(expected, parsed, out)
        results.append({'sn': i, 'Guideline': guideline, 'Command': cmd, 'Expected': expected, 'ActualOutput': out, 'Parsed': parsed, 'Status': status, 'Note': reason})
        if status != 'Pass':
            failed.append({'sn': i, 'Guideline': guideline, 'Command': cmd, 'Expected': expected, 'Status': status, 'Reason': reason})

# write outputs
out_json = inp.parent / 'output.json'
with out_json.open('w', encoding='utf-8') as f:
    json.dump(results, f, indent=2, ensure_ascii=False)

out_failed = inp.parent / 'failed_out.csv'
with out_failed.open('w', newline='', encoding='utf-8') as f:
    w = csv.DictWriter(f, fieldnames=['sn','Guideline','Command','Expected','Status','Reason'])
    w.writeheader()
    for fr in failed:
        w.writerow(fr)

print(f"Wrote {out_json} ({len(results)} items) and {out_failed} ({len(failed)} failures).")
print("If you see permission errors (Reason contains 'Permission error'), re-run this script from an elevated Administrator shell.")
