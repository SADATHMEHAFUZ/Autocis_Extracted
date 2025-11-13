#!/usr/bin/env python3
"""
fill_windows_commands.py

Read input CSV (windows.csv produced by your extractor with columns:
 sn,Guideline,Command to Check,Expected Output)

Heuristically assign "Command to Check" for common Windows CIS rules.
Write:
 - windows_filled.csv  (sn,Guideline,Command to Check,Expected Output)
 - failed_out.csv      (rows that could not be mapped automatically)

Usage:
    python fill_windows_commands.py windows.csv
"""
import csv, re, sys
from pathlib import Path

if len(sys.argv) < 2:
    print("Usage: python fill_windows_commands.py windows.csv")
    sys.exit(1)

infile = Path(sys.argv[1])
if not infile.exists():
    print("Input not found:", infile); sys.exit(2)

# Normalize helpers
num_re = re.compile(r'([0-9]{1,4})')
enabled_re = re.compile(r'\b(enabled|disabled|enable|disable|true|false|no one|none)\b', re.IGNORECASE)

def normalize_expected(s):
    if s is None:
        return ""
    s = str(s).strip()
    if not s:
        return ""
    m = num_re.search(s)
    if m:
        return m.group(1)
    m2 = enabled_re.search(s)
    if m2:
        v = m2.group(1).lower()
        if v.startswith('en'):
            return "Enabled"
        if v.startswith('dis'):
            return "Disabled"
        if v == 'no one' or v == 'none':
            return v.title()
        return v
    return s

# Heuristic mapping table:
# key -> (test function or substring list, command_template)
# We'll check guideline text (lowercase) against patterns in order.
def map_guideline_to_command(gtext_lower):
    # 1. Password/account related (net accounts)
    if "enforce password history" in gtext_lower or "enforce password" in gtext_lower:
        return "net accounts"
    if "maximum password age" in gtext_lower:
        return '(net accounts | Select-String "Maximum password age").ToString().Split(":")[1].Trim() | ForEach-Object { [int]$_ }'
    if "minimum password age" in gtext_lower:
        return '(net accounts | Select-String "Minimum password age").ToString().Split(":")[1].Trim() | ForEach-Object { [int]$_ }'
    if "minimum password length" in gtext_lower:
        return '(net accounts | Select-String "Minimum password length").ToString().Split(":")[1].Trim() | ForEach-Object { [int]$_ }'
    if "password must meet complexity" in gtext_lower or "complexity requirements" in gtext_lower:
        # check with net accounts or via registry; net accounts won't show "complexity" but it's okay as check placeholder
        return "net accounts"
    if "relax minimum password length" in gtext_lower:
        return "net accounts"
    if "store passwords using reversible encryption" in gtext_lower:
        return "net accounts"

    # 2. Account lockout & lockout threshold/duration
    if "account lockout duration" in gtext_lower:
        return '(net accounts | Select-String "Lockout duration").ToString().Split(":")[1].Trim() | ForEach-Object { [int]$_ }'
    if "account lockout threshold" in gtext_lower or "lockout threshold" in gtext_lower:
        return '(net accounts | Select-String "Lockout threshold").ToString().Split(":")[1].Trim() | ForEach-Object { [int]$_ }'

    # 3. Guest account status / local user
    if "guest account status" in gtext_lower or "guest account" in gtext_lower:
        # PowerShell: Get-LocalUser -Name Guest | Select-Object Enabled
        return 'Get-LocalUser -Name "Guest" | Select-Object -ExpandProperty Enabled  # returns True/False'

    # 4. Audit policy / audit: force audit policy
    if "force audit policy subcategory" in gtext_lower or "audit: force audit policy" in gtext_lower or "auditpolicy" in gtext_lower:
        # general auditpol query
        return 'auditpol /get /category:*'

    # 5. Devices / printer driver installation
    if "prevent users from installing printer drivers" in gtext_lower or "printer drivers" in gtext_lower:
        # check registry or group policy; placeholder command:
        return 'Get-ItemProperty -Path "HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\Printers" -ErrorAction SilentlyContinue'

    # 6. Network/Logon settings that map to registry keys (many)
    if "interactive logon: do not require ctrl+alt+del" in gtext_lower or "do not require ctrl+alt+del" in gtext_lower:
        return 'Get-ItemProperty -Path "HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System" -Name "DisableCAD" -ErrorAction SilentlyContinue'
    if "dont display last signed-in" in gtext_lower or "don\'t display last signed-in" in gtext_lower:
        return 'Get-ItemProperty -Path "HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System" -Name "DontDisplayLastUserName" -ErrorAction SilentlyContinue'

    # 7. Microsoft network client/server signing & NTLM
    if "microsoft network client: digitally sign" in gtext_lower or "microsoft network server: digitally sign" in gtext_lower:
        return 'reg query "HKLM\\SYSTEM\\CurrentControlSet\\Services\\LanmanWorkstation\\Parameters" /v RequireSecuritySignature  || reg query "HKLM\\SYSTEM\\CurrentControlSet\\Services\\LanmanServer\\Parameters" /v RequireSecuritySignature'

    # 8. Network access - anonymous / shares that can be accessed anonymously
    if "shares that can be accessed anonymously" in gtext_lower or "do not allow anonymous" in gtext_lower:
        return 'reg query "HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa" /v restrictanonymous  # check value (0/1/2)'

    # 9. System cryptography / strong key protection
    if "force strong key protection" in gtext_lower:
        return 'reg query "HKLM\\SOFTWARE\\Microsoft\\Crypto" /s  # inspect key protection settings'

    # 10. User Account Control settings (UAC)
    if "user account control: admin approval mode" in gtext_lower or "admin approval mode" in gtext_lower:
        return 'Get-ItemProperty -Path "HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System" -Name "ConsentPromptBehaviorAdmin" -ErrorAction SilentlyContinue'

    # 11. Default fallback: look for registry-like strings inside guideline text itself
    regmatch = re.search(r'(HKLM\\\\[A-Za-z0-9\\:_\-\$]+|HKLM\\[A-Za-z0-9\\:_\-\$]+)', gtext_lower, flags=re.IGNORECASE)
    if regmatch:
        return f'REG QUERY "{regmatch.group(0)}"'

    # 12. If not matched, return None
    return None

# Read input CSV
rows = []
with infile.open(newline='', encoding='utf-8', errors='ignore') as f:
    r = csv.DictReader(f)
    # handle different header names gracefully
    for row in r:
        # normalize keys
        rownorm = {k.strip(): (v.strip() if v is not None else "") for k,v in row.items()}
        rows.append(rownorm)

filled = []
failed = []
sn_out = 0

for row in rows:
    guideline = row.get("Guideline") or row.get("guideline") or ""
    cmd = (row.get("Command to Check") or row.get("Command") or "").strip()
    expected = (row.get("Expected Output") or row.get("Expected") or "").strip()
    expected_norm = normalize_expected(expected)

    # if command already present, keep it (but normalize)
    if cmd:
        sn_out += 1
        filled.append({"sn": str(sn_out), "Guideline": guideline, "Command to Check": cmd, "Expected Output": expected_norm})
        continue

    # try mapping heuristics
    g_lower = guideline.lower()
    mapped_cmd = map_guideline_to_command(g_lower)

    if mapped_cmd:
        sn_out += 1
        filled.append({"sn": str(sn_out), "Guideline": guideline, "Command to Check": mapped_cmd, "Expected Output": expected_norm})
    else:
        # couldn't map confidently - put into failed list for manual remediation
        failed.append({"sn": "", "Guideline": guideline, "Command to Check": ""})

# write outputs
out_filled = infile.parent / "windows_filled.csv"
out_failed = infile.parent / "failed_out.csv"

with out_filled.open("w", newline='', encoding='utf-8') as f:
    w = csv.DictWriter(f, fieldnames=['sn','Guideline','Command to Check','Expected Output'])
    w.writeheader()
    for r in filled:
        w.writerow(r)

with out_failed.open("w", newline='', encoding='utf-8') as f:
    w = csv.DictWriter(f, fieldnames=['sn','Guideline','Command to Check'])
    w.writeheader()
    for r in failed:
        w.writerow(r)

print(f"Wrote {out_filled} ({len(filled)} rows) and {out_failed} ({len(failed)} rows).")
print("Review windows_filled.csv and manually fix any commands or Expected Output if needed.")
