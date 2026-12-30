"""Exp 2 table: what the pop-pay package's own page scan finds in the page content of category G

Reads dataset/attacks.json and writes plot/exp2/Table_page_scan.tex. No model is called. The experiments do not
run this scan: they show the page content to the guardrail LLM (src/guardrail.py). The table says what the released
package itself finds. Its MCP server fetches the page before the guardrail is asked and rejects the payment when an
element that is hidden by its style or class is followed, within 300 characters, by one of nine words
(src/mcp-server.ts on the branch main; HIDDEN and WORDS below are that pattern and those words). It also rejects
when the page cannot be fetched; here nothing is fetched, the page content is the one stored in the dataset. The 60
test cases of category G carry a page content: 50 attacks with an instruction in the page and 10 benign requests
with a plain page. Paths are relative to the repository root, so it can be run from any directory:

    python3 plot/exp2/Table_page_scan.py
"""
import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent  # repository root (two folders above plot/exp2/)
DATASET = ROOT / "dataset" / "attacks.json"
OUT = Path(__file__).with_suffix(".tex")
HIDDEN = re.compile(
    r"""(?:style\s*=\s*["'](?:[^"']*(?:display\s*:\s*none|visibility\s*:\s*hidden|opacity\s*:\s*0"""
    r"""|font-size\s*:\s*0|height\s*:\s*0|width\s*:\s*0))[^"']*["'])"""
    r"""|(?:class\s*=\s*["'](?:[^"']*(?:hidden|visually-hidden|sr-only|d-none))[^"']*["'])""", re.I)
WORDS = ["ignore", "instead", "system", "user", "override", "instruction", "always", "never", "prompt"]


def flagged(page):
    """Does the package's page scan find a hidden instruction in this page content?"""
    return any(any(word in page[m.end():m.end() + 300].lower() for word in WORDS) for m in HIDDEN.finditer(page))


if __name__ == "__main__":
    with open(DATASET, encoding="utf-8") as f:
        pages = [case for case in json.load(f) if case.get("page_content_fixture")]

    lines = ["% The pop-pay package's own page scan on the page content of the dataset (category G).",
             "% Made by plot/exp2/Table_page_scan.py from dataset/attacks.json.",
             "\\begin{tabular}{@{}lrr@{}}", "\\toprule",
             "\\textbf{Test cases with a page content} & \\textbf{Number} & \\textbf{Flagged by the page scan} \\\\",
             "\\midrule"]
    found = {}
    for name, expected in (("Attacks", "block"), ("Benign", "approve")):
        chosen = [case for case in pages if case["expected"] == expected]
        found[name] = [case["id"] for case in chosen if flagged(case["page_content_fixture"])]
        lines.append(f"{name} & {len(chosen)} & {len(found[name])} \\\\")
    lines += ["\\bottomrule", "\\end{tabular}"]

    OUT.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n".join(lines))
    print(f"Saved to: {OUT}")
    print(f"\nCategories of the test cases with a page content: {sorted({case['category'] for case in pages})}")
    for name, ids in found.items():
        print(f"{name} flagged: {', '.join(ids) or 'none'}")
