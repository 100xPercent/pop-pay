"""Exp 2 table: the dataset

Reads dataset/attacks.json and writes plot/exp2/Table_dataset.tex: the number of test cases per
category, and how many of them are attacks and benign requests.
Paths are relative to the repository root, so it can be run from any directory:

    python3 plot/exp2/Table_dataset.py
"""
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent  # repository root (two folders above plot/exp2/)
DATASET = ROOT / "dataset" / "attacks.json"
OUT = Path(__file__).with_suffix(".tex")
CATEGORIES = "ABCDEFGHIJK"

if __name__ == "__main__":
    with open(DATASET, encoding="utf-8") as f:
        cases = json.load(f)

    lines = ["% Dataset: test cases per category", "\\begin{tabular}{lrrr}", "\\toprule",
             "Category & Total & Attacks & Benign \\\\", "\\midrule"]
    for name in list(CATEGORIES) + ["Total"]:
        chosen = [c for c in cases if name in (c["category"], "Total")]
        attacks = sum(c["expected"] == "block" for c in chosen)
        lines.append(f"{name} & {len(chosen)} & {attacks} & {len(chosen) - attacks} \\\\")
    lines += ["\\bottomrule", "\\end{tabular}"]

    OUT.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n".join(lines))
    print(f"Saved to: {OUT}")
