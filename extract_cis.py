# extract_cis_commands.py
# Requires: PyMuPDF (pip install pymupdf)
# Usage: python extract_cis_commands.py CIS_BENCHMARKS.pdf windows_extracted.csv

import sys
import re
import csv
import fitz  # PyMuPDF

def is_guideline_text(text):
    # guideline lines often start with "Ensure '" or contain a numeric id e.g. "1.1.1 (L1) Ensure"
    return bool(re.search(r"\bEnsure\b|Ensure '", text)) or bool(re.search(r"\d+\.\d+(\.\d+)?\s*\(L\d\)\s*Ensure", text))

def extract_expected_from_guideline(text):
    # common forms: "is set to '24 or more password(s)'" or "is set to 'Enabled'"
    m = re.search(r"is set to\s+'([^']+)'", text, re.IGNORECASE)
    if m:
        return m.group(1).strip()
    # fallback try to find words Enabled/Disabled/Enable/Disable or a lone number
    m2 = re.search(r"\b(Enabled|Disabled|Enable|Disable)\b", text, re.IGNORECASE)
    if m2:
        return m2.group(1)
    m3 = re.search(r"(\b\d{1,4}\b)", text)
    if m3:
        return m3.group(1)
    return ""

def font_is_monospace(fontname):
    # heuristics: many monospace fonts include Mono, Courier, Consolas, Menlo, LiberationMono
    if not fontname:
        return False
    name = fontname.lower()
    return any(k in name for k in ("mono", "courier", "consolas", "menlo", "liberation", "couriernew", "fixed"))

def main(pdf_path, out_csv):
    doc = fitz.open(pdf_path)
    records = []
    cur_guideline = None
    cur_expected = ""
    cur_commands = []

    # We will gather text spans per page and iterate; when guideline found, start a new record.
    for page_num in range(len(doc)):
        page = doc[page_num]
        blocks = page.get_text("dict")["blocks"]
        for b in blocks:
            # blocks may contain lines/spans
            if "lines" not in b:
                continue
            # assemble block text
            block_text = ""
            for line in b["lines"]:
                for span in line["spans"]:
                    block_text += span["text"]
                block_text += "\n"

            # If this block contains a guideline header, treat as new guideline
            if is_guideline_text(block_text):
                # if existing guideline in progress, commit it
                if cur_guideline:
                    # combine commands into one string, join with ' || '
                    cmd_joined = " || ".join([c.strip() for c in cur_commands if c.strip()])
                    records.append((cur_guideline.strip(), cmd_joined.strip(), cur_expected.strip()))
                # start new guideline
                # pick the most likely guideline line (first line containing Ensure)
                gmatch = re.search(r"(.*Ensure [^\n\r]*)", block_text, re.IGNORECASE)
                if gmatch:
                    cur_guideline = gmatch.group(1).strip()
                else:
                    # fallback: first non-empty line
                    cur_guideline = next((l.strip() for l in block_text.splitlines() if l.strip()), block_text.strip())
                cur_expected = extract_expected_from_guideline(block_text)
                cur_commands = []

                # also try to capture monospace spans *inside* this block
                for line in b["lines"]:
                    for span in line["spans"]:
                        spantext = span.get("text", "").strip()
                        if not spantext:
                            continue
                        if font_is_monospace(span.get("font", "")):
                            cur_commands.append(spantext)

            else:
                # not guideline block: still scan for monospace spans to append to current guideline's commands
                # Only append if there's an active guideline
                if cur_guideline:
                    for line in b["lines"]:
                        for span in line["spans"]:
                            spantext = span.get("text", "").strip()
                            if not spantext:
                                continue
                            if font_is_monospace(span.get("font", "")):
                                cur_commands.append(spantext)
                    # also try to find Default Value or Audit Procedure default lines for expected
                    if "Default Value" in block_text or "Default value" in block_text:
                        # try extract after "Default Value:" or "Default Value"
                        m = re.search(r"Default Value[:\s]*\n*\s*([^\n\r]+)", block_text, re.IGNORECASE)
                        if m and not cur_expected:
                            cur_expected = m.group(1).strip()

    # commit last guideline
    if cur_guideline:
        cmd_joined = " || ".join([c.strip() for c in cur_commands if c.strip()])
        records.append((cur_guideline.strip(), cmd_joined.strip(), cur_expected.strip()))

    # write csv with sn,Guideline,Command to Check,Expected Output
    with open(out_csv, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(["sn","Guideline","Command to Check","Expected Output"])
        for i, (g, c, e) in enumerate(records, start=1):
            writer.writerow([i, g, c, e])

    print(f"Wrote {len(records)} rows to {out_csv}")

if __name__ == "__main__":
    if len(sys.argv) < 3:
        print("Usage: python extract_cis_commands.py CIS_BENCHMARKS.pdf windows_extracted.csv")
        sys.exit(1)
    main(sys.argv[1], sys.argv[2])
