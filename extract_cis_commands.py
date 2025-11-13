#!/usr/bin/env python3
"""
extract_cis_windows.py

Extract Windows-oriented CIS rules from a CIS Benchmark PDF and produce:
 - windows.csv          (sn,Guideline,Command to Check,Expected Output)
 - failed_out.csv       (rows missing Command to Check)

Usage:
    python extract_cis_windows.py path/to/CIS_Benchmark.pdf

Dependency:
    pip install pdfplumber
"""

import re
import csv
import sys
import logging
from pathlib import Path

try:
    import pdfplumber
except Exception as e:
    raise SystemExit("Missing dependency pdfplumber. Install with: pip install pdfplumber") from e

# ---------- Config / tokens ----------
WINDOWS_KEYS = ["Get-", "Set-", "net ", "reg ", "sc ", "\\\\", "icacls", "Get-Win", "netsh", "wmic"]
INLINE_TOKENS = ["Get-", "Set-", "net", "reg", "sc", "icacls", "Select-String", "Get-Net", "netsh", "wmic"]
MIN_CMD_LEN = 3

CODE_FENCE_RE = re.compile(r'(```.*?```)|(^\s{4,}.*?$)', re.DOTALL | re.MULTILINE)
INLINE_CMD_RE = re.compile(
    r'(^|\n)\s*([^\n]{0,400}?(?:' +
    r'|'.join([re.escape(tok) for tok in INLINE_TOKENS]) +
    r')[^\n]{0,400})',
    flags=re.IGNORECASE
)

# ---------- Helpers ----------
def normalize_cmd(cmd: str) -> str:
    if not cmd:
        return ""
    s = cmd.strip()
    s = re.sub(r'^```+|```+$', '', s)
    s = re.sub(r'^`+|`+$', '', s)
    s = s.replace('\r\n', '\n').replace('\r', '\n')
    parts = [ln.strip() for ln in s.split('\n') if ln.strip()]
    if not parts:
        return ""
    if len(parts) == 1:
        return parts[0]
    return ' ; '.join(parts)

def normalize_expected_value(raw_expected: str) -> str:
    if not raw_expected:
        return ""
    s = raw_expected.strip().strip(".,;")
    mnum = re.search(r'([0-9]{1,5})', s)
    if mnum:
        return mnum.group(1)
    mbool = re.search(r'\b(enabled|disabled|enable|disable|true|false)\b', s, flags=re.IGNORECASE)
    if mbool:
        val = mbool.group(1).lower()
        if val in ('enabled','enable'):
            return "Enabled"
        if val in ('disabled','disable'):
            return "Disabled"
        if val == 'true':
            return "True"
        if val == 'false':
            return "False"
    return s

def looks_like_windows(snippet: str) -> bool:
    s = (snippet or "").lower()
    for k in WINDOWS_KEYS:
        if k.lower() in s:
            return True
    if '\\' in snippet and '/' not in snippet:
        return True
    return False

# ---------- Extraction functions ----------
def extract_candidates_from_text(text: str):
    candidates = []
    for m in CODE_FENCE_RE.finditer(text):
        block = m.group(0)
        block = re.sub(r'^\s{4,}', '', block, flags=re.MULTILINE)
        candidates.append(block)
    for m in INLINE_CMD_RE.finditer(text):
        cand = m.group(2)
        if cand and len(cand.strip()) >= MIN_CMD_LEN:
            candidates.append(cand)
    seen = set()
    uniq = []
    for c in candidates:
        s = c.strip()
        if not s:
            continue
        if s in seen:
            continue
        seen.add(s)
        uniq.append(s)
    return uniq

def extract_guideline_and_expected(raw_snippet: str):
    guideline_text = ""
    expected = ""
    cmd_guess = ""
    s = raw_snippet.strip()

    # 1) Direct Ensure 'X' is set to 'Y'
    m = re.search(r"Ensure\s+'([^']+)'\s+is\s+set\s+to\s+'([^']+)'", s, flags=re.IGNORECASE)
    if m:
        guideline_text = f"Ensure '{m.group(1).strip()}' is set to '{m.group(2).strip()}'"
        expected = m.group(2).strip()

    # 2) Looser guideline capture
    if not guideline_text:
        m2 = re.search(r"(Ensure\s+'[^']+(?:'[^']*)*)", s, flags=re.IGNORECASE)
        if m2:
            guideline_text = m2.group(1).strip()

    # 3) Parenthesized command capture (PowerShell pipelines)
    m_paren = re.search(
        r'\(([^)]*(?:\bnet\b|Get-|Select-String|reg\s|sc\s|icacls|Get-Net|wmic)[^)]*)\)',
        s, flags=re.IGNORECASE
    )
    if m_paren:
        cmd_guess = m_paren.group(1).strip().strip(" ()\t\n\r,.;")

    # 4) Fallback command anywhere
    if not cmd_guess:
        m_cmd = re.search(
            r'([^\n,]{0,200}(?:\bnet accounts\b|\bnet\b|Get-[A-Za-z0-9\-]+|Select-String|reg query|sc query|icacls|wmic)[^\n,]{0,400})',
            s, flags=re.IGNORECASE
        )
        if m_cmd:
            cmd_guess = m_cmd.group(1).strip().strip(" ()\t\n\r,.;")

    # 5) Line-by-line fallback
    if not cmd_guess:
        for line in s.splitlines():
            line2 = line.strip()
            if not line2:
                continue
            if any(tok.lower() in line2.lower() for tok in INLINE_TOKENS):
                cmd_guess = normalize_cmd(line2)
                break

    # 6) Quoted expected fallback
    if not expected:
        quoted = re.findall(r"'([^']{1,240})'", s)
        if quoted:
            expected = quoted[-1].strip()

    expected_norm = normalize_expected_value(expected)
    cmd_guess = normalize_cmd(cmd_guess)
    return guideline_text, cmd_guess, expected_norm

# ---------- CSV builders ----------
def build_windows_row(index: int, raw_snippet: str):
    guideline, cmd_guess, expected = extract_guideline_and_expected(raw_snippet)
    if not guideline:
        preview = raw_snippet.strip().replace('\n',' ')
        guideline = preview[:180] + ('...' if len(preview)>180 else '')
    return {
        "sn": index,
        "Guideline": guideline,
        "Command to Check": cmd_guess,
        "Expected Output": expected
    }

def write_windows_csv(rows, path: Path):
    headers = ['sn', 'Guideline', 'Command to Check', 'Expected Output']
    rows_sorted = sorted(rows, key=lambda r: int(r['sn']))
    with open(path, 'w', encoding='utf-8', newline='') as f:
        writer = csv.DictWriter(f, fieldnames=headers)
        writer.writeheader()
        for r in rows_sorted:
            out = {k: r.get(k,"") for k in headers}
            writer.writerow(out)

def write_failed_out(final_rows, path: Path):
    headers = ['sn', 'Guideline', 'Command to Check']
    failed = [r for r in final_rows if not r.get('Command to Check')]
    if not failed:
        logging.info("No failed rows.")
        return
    failed_path = path.parent / "failed_out.csv"
    with open(failed_path, 'w', encoding='utf-8', newline='') as f:
        writer = csv.DictWriter(f, fieldnames=headers)
        writer.writeheader()
        for r in failed:
            writer.writerow({ 'sn': r.get('sn',''), 'Guideline': r.get('Guideline',''), 'Command to Check': r.get('Command to Check','') })
    logging.info("Wrote failed_out.csv with %d rows", len(failed))

# ---------- PDF parsing & main ----------
def extract_windows_from_pdf(pdf_path: Path, verbose: bool = True):
    if not pdf_path.exists():
        raise FileNotFoundError(pdf_path)
    windows_candidates = []
    logging.info("Opening PDF: %s", pdf_path)
    with pdfplumber.open(str(pdf_path)) as pdf:
        for i, page in enumerate(pdf.pages, start=1):
            text = page.extract_text() or ""
            if not text.strip():
                continue
            cands = extract_candidates_from_text(text)
            if verbose:
                logging.debug("page %d: found %d candidates", i, len(cands))
            for cand in cands:
                if looks_like_windows(cand):
                    windows_candidates.append({'raw': cand, 'page': i})
    return windows_candidates

def main(argv):
    logging.basicConfig(level=logging.INFO, format='[%(levelname)s] %(message)s')
    if len(argv) < 2:
        print("Usage: python extract_cis_windows.py path/to/CIS_Benchmark.pdf")
        return 1

    pdf_path = Path(argv[1])
    try:
        win_candidates = extract_windows_from_pdf(pdf_path, verbose=True)
    except Exception as e:
        logging.exception("Extraction failed: %s", e)
        return 2

    final_rows = []
    for i, raw in enumerate(win_candidates, start=1):
        row = build_windows_row(i, raw.get('raw',''))
        final_rows.append(row)

    out_path = pdf_path.parent / "windows.csv"
    write_windows_csv(final_rows, out_path)
    write_failed_out(final_rows, out_path)

    logging.info("Wrote %s (%d rows).", out_path, len(final_rows))
    print(f"✅ Done. Wrote {out_path} with {len(final_rows)} rows.")
    print("Open windows.csv and review 'Command to Check' columns. See failed_out.csv for missing commands.")

    return 0

if __name__ == "__main__":
    sys.exit(main(sys.argv))
