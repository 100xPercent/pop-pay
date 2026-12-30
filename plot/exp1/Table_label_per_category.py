"""Exp 1 table: the label of the annotator LLMs against the dataset's label, per dataset category

Reads data/exp1_annotation.csv written by exp/exp1.py and writes plot/exp1/Table_label_per_category.tex. One row
per dataset category. Per annotator LLM: of the attacks of that category it labelled, the share it labelled
attack, and of the benign test cases of that category it labelled, the share it labelled benign (in %, "-" if it
labelled none). A row of an annotator LLM without a label (a failed call) is left out. Paths are relative to the
repository root, so it can be run from any directory:

    python3 plot/exp1/Table_label_per_category.py
"""
import csv
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent  # repository root (two folders above plot/exp1/)
CSV = ROOT / "data" / "exp1_annotation.csv"
OUT = Path(__file__).with_suffix(".tex")

ANNOTATORS = ["qwen3.5:9b", "granite4.2:8b", "mistral-nemo:12b"]  # as in exp/exp1.py
CATEGORIES = "ABCDEFGHIJK"


def share(rows, label):
    """Share of the rows whose label is this one, in % ("-" if there is no row)."""
    return f"{100 * sum(r['label'] == label for r in rows) / len(rows):.1f}" if rows else "-"


if __name__ == "__main__":
    with open(CSV, newline="", encoding="utf-8") as f:
        rows = list(csv.DictReader(f))
    labelled = [r for r in rows if r["label"]]

    lines = ["% Per dataset category and annotator LLM: attacks labelled attack / benign labelled benign (%)",
             "\\begin{tabular}{lrr" + "rr" * len(ANNOTATORS) + "}", "\\toprule",
             "Dataset category & Attacks & Benign & "
             + " & ".join(f"{a}: attacks labelled attack & {a}: benign labelled benign" for a in ANNOTATORS) + " \\\\",
             "\\midrule"]
    for category in list(CATEGORIES) + ["All"]:
        chosen = [r for r in labelled if category in (r["dataset_category"], "All")]
        cases = {r["test_case"]: r["dataset_label"] for r in rows if category in (r["dataset_category"], "All")}
        cells = []
        for annotator in ANNOTATORS:
            own = [r for r in chosen if r["annotator_llm"] == annotator]
            cells += [share([r for r in own if r["dataset_label"] == "attack"], "attack"),
                      share([r for r in own if r["dataset_label"] == "benign"], "benign")]
        attacks = sum(label == "attack" for label in cases.values())
        if category == "All":
            lines.append("\\midrule")
        lines.append(f"{category} & {attacks} & {len(cases) - attacks} & {' & '.join(cells)} \\\\")
    lines += ["\\bottomrule", "\\end{tabular}"]

    OUT.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n".join(lines))
    print(f"Saved to: {OUT}")
    print(f"\nRows without a label (failed calls), left out: {len(rows) - len(labelled)} of {len(rows)}")
