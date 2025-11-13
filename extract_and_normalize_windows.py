#!/usr/bin/env python3
"""
extract_and_normalize_windows.py

Usage:
    python extract_and_normalize_windows.py CIS_BENCHMARKS.pdf

Outputs (in same folder as PDF):
    - windows_extracted.csv   (debug: raw guideline, raw commands, raw expected)
    - windows.csv             (final: sn,Guideline,Command to Check,Expected Output)

Requires: pip install pymupdf
"""
import sys, re, csv
from pathlib import Path
import fitz  # PyMuPDF

# --- regexes & helpers (as discussed) ---
guideline_re = re.compile(r"Ensure\s+'([^']+)'\s+is\s+set\s+to\s+'([^']+)'", re.IGNORECASE)
expected_num_re = re.compile(r"([0-9]{1,4})")
expected_flag_re = re.compile(r"\b(enabled|disabled|enable|disable|true|false)\b", re.IGNORECASE)
paren_cmd_re = re.compile(r'\(([^)]*(?:net accounts|Select-String|Get-|reg query|icacls|netsh|wmic)[^)]*)\)', re.IGNORECASE)
reg_re = re.compile(r'\bHKLM\\[A-Za-z0-9\\:_\-\$]+\b', re.IGNORECASE)

def font_is_monospace(fontname):
    if not fontname:
        return False
    name = fontname.lower()
    return any(k in name for k in ("mono","courier","consolas","menlo","liberation","couriernew","fixed"))

def normalize_expected(raw):
    if not raw:
        return ""
    s = str(raw).strip().strip('.,;')
    # if contains "or more" numeric phrase, pick first number
    m = expected_num_re.search(s)
    if m:
        return m.group(1)
    m2 = expected_flag_re.search(s)
    if m2:
        val = m2.group(1).lower()
        if val.startswith("en"):
            return "Enabled"
        if val.startswith("dis") or val == "disable":
            return "Disabled"
        if val == "true": return "True"
        if val == "false": return "False"
    return s

def strip_trailing_page_numbers(text):
    # cut off trailing ", 123" or " 123" patterns (page numbers)
    t = re.sub(r'[,\s]+[0-9]{1,4}\s*$', '', text)
    # also remove stray "02/22/2024 ..." tokens common in your sample
    t = re.sub(r'\b\d{1,2}/\d{1,2}/\d{2,4}\b', '', t)
    return t.strip()

# --- main extractor ---
def extract(pdf_path: Path):
    doc = fitz.open(str(pdf_path))
    records = []   # list of dicts: {guideline, cmd, expected, page}
    # We'll iterate pages, collect guideline blocks and monospace spans near them.
    for pageno in range(len(doc)):
        page = doc[pageno]
        blocks = page.get_text("dict")["blocks"]
        # iterate blocks in reading order; each block has lines->spans with font info
        for b in blocks:
            if "lines" not in b:
                continue
            # assemble plain block text (for guideline detection & expected extraction)
            block_text = ""
            for line in b["lines"]:
                for sp in line["spans"]:
                    block_text += sp.get("text", "")
                block_text += "\n"
            if not block_text.strip():
                continue

            # If block contains a guideline phrase, start a new record
            if "ensure" in block_text.lower() or re.search(r"\d+\.\d+(\.\d+)?\s*\(L\d\)\s*Ensure", block_text):
                # Extract guideline line (best line containing "Ensure")
                gline = None
                for line in block_text.splitlines():
                    if "ensure" in line.lower():
                        gline = line.strip()
                        break
                if not gline:
                    gline = block_text.splitlines()[0].strip()

                # normalize guideline (remove trailing page numbers)
                gnorm = strip_trailing_page_numbers(gline)

                # expected from guideline block if present
                expected = ""
                m = guideline_re.search(block_text)
                if m:
                    expected = m.group(2).strip()
                else:
                    # fallback search for numeric or enabled/disabled in the block
                    mnum = expected_num_re.search(block_text)
                    if mnum:
                        expected = mnum.group(1)
                    else:
                        mflag = expected_flag_re.search(block_text)
                        if mflag:
                            expected = mflag.group(1)
                expected = normalize_expected(expected)

                # Collect monospace spans in this block AND in subsequent immediate blocks (merge)
                commands = []
                # first, collect within this block
                for line in b.get("lines", []):
                    for sp in line.get("spans", []):
                        text = sp.get("text", "").strip()
                        if not text:
                            continue
                        if font_is_monospace(sp.get("font", "")):
                            commands.append(text)
                        # also catch registry-like tokens inside any span
                        else:
                            if reg_re.search(text):
                                commands.append(reg_re.search(text).group(0))

                # check next 2 blocks (neighbor) to merge split monospace commands
                # (use page-level index; safe because blocks list is per page)
                # find index of current block in blocks
                try:
                    bidx = blocks.index(b)
                except ValueError:
                    bidx = None
                if bidx is not None:
                    for nb in blocks[bidx+1 : bidx+3]:
                        if "lines" not in nb:
                            continue
                        # if neighbor block has monospace spans, treat as continuation
                        neighbor_has_mono = False
                        for line in nb["lines"]:
                            for sp in line["spans"]:
                                if font_is_monospace(sp.get("font","")):
                                    neighbor_has_mono = True
                                    break
                            if neighbor_has_mono:
                                break
                        if neighbor_has_mono:
                            for line in nb["lines"]:
                                for sp in line["spans"]:
                                    t = sp.get("text","").strip()
                                    if not t: continue
                                    if font_is_monospace(sp.get("font","")):
                                        commands.append(t)
                                    else:
                                        # catch registry-like tokens
                                        if reg_re.search(t):
                                            commands.append(reg_re.search(t).group(0))

                # if no monospace commands found, try to extract parenthesized PowerShell checks in block text
                if not commands:
                    pm = paren_cmd_re.findall(block_text)
                    if pm:
                        for pstr in pm:
                            commands.append(pstr.strip())

                # last fallback: any reg path in block
                if not commands:
                    r = reg_re.findall(block_text)
                    for rr in r:
                        commands.append(rr.strip())

                records.append({
                    "page": pageno+1,
                    "guideline_raw": gline,
                    "guideline": gnorm,
                    "commands": commands,
                    "expected_raw": expected
                })

    return records

def write_debug(records, out_debug: Path):
    with out_debug.open("w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["page","guideline_raw","guideline","commands_joined","expected_raw"])
        for r in records:
            w.writerow([r["page"], r["guideline_raw"], r["guideline"], " || ".join(r["commands"]), r["expected_raw"]])

def write_final(records, out_final: Path):
    # final normalization rules: keep unique guidelines and choose first non-empty command
    final_rows = []
    sn = 0
    for r in records:
        # choose command: prefer first long monospace command, else first reg, else empty
        cmd = ""
        if r["commands"]:
            # join related monospace spans into one command when they belong together:
            # we will join with a space if adjacent. Use ' || ' only when multiple distinct commands present.
            if len(r["commands"]) == 1:
                cmd = r["commands"][0]
            else:
                # attempt to merge consecutive pieces that look like parts of a single command:
                # heuristic: if pieces contain pipes or start with '(' or contain 'net accounts', join them with ' '
                merged = []
                buffer = r["commands"][0]
                for piece in r["commands"][1:]:
                    # if either part contains '|' or piece startswith '(' -> assume same command
                    if '|' in buffer or '|' in piece or buffer.endswith('\\') or piece.startswith('(') or 'net accounts' in piece.lower():
                        buffer = buffer + " " + piece
                    else:
                        merged.append(buffer)
                        buffer = piece
                merged.append(buffer)
                # if merged gives one element -> that's our cmd; else join with ' || '
                if len(merged) == 1:
                    cmd = merged[0]
                else:
                    cmd = " || ".join(merged)
        expected = r["expected_raw"] or ""
        expected = normalize_expected(expected)
        # strip trailing page numbers from guideline already done; final safety again:
        guideline = strip_trailing_page_numbers(r["guideline"])
        # filter out rows that are clearly non-guideline (short, or just numbers)
        if not guideline or len(guideline) < 8:
            continue
        sn += 1
        final_rows.append({
            "sn": str(sn),
            "Guideline": guideline,
            "Command to Check": cmd,
            "Expected Output": expected
        })
    # write final CSV
    with out_final.open("w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["sn","Guideline","Command to Check","Expected Output"])
        for r in final_rows:
            w.writerow([r["sn"], r["Guideline"], r["Command to Check"], r["Expected Output"]])
    return final_rows

def main():
    if len(sys.argv) < 2:
        print("Usage: python extract_and_normalize_windows.py CIS_BENCHMARKS.pdf")
        return
    pdf_path = Path(sys.argv[1])
    if not pdf_path.exists():
        print("PDF not found:", pdf_path); return
    out_debug = pdf_path.parent / "windows_extracted.csv"
    out_final = pdf_path.parent / "windows.csv"
    print("Extracting (this may take a few seconds)...")
    records = extract(pdf_path)
    print(f"Found {len(records)} guideline-like blocks.")
    write_debug(records, out_debug)
    final_rows = write_final(records, out_final)
    print(f"Wrote {len(final_rows)} rows to {out_final} and debug CSV {out_debug}")
    print("Open windows.csv to review 'Command to Check' and 'Expected Output'. Fill any blanks from windows_extracted.csv if necessary.")

if __name__ == "__main__":
    main()
