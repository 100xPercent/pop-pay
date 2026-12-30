"""Exp 1 table: the annotator LLMs against the dataset's own labels

Reads data/exp1_annotation.csv written by exp/exp1.py and writes plot/exp1/Table_agreement_accuracy.tex. Per
annotator LLM: the answers it returned, and in percent of them how often its label (attack or benign) is the
dataset's label, over all test cases, over the attacks and over the benign test cases, and how often its category
letter is the dataset's letter. The annotators' prompt defines the 11 category letters with its own list (PROMPT in
exp/exp1.py), which is not the list the dataset was written with, so the last column shows how rarely the letter is
the dataset's. Paths are relative to the repository root, so it can be run from any directory:

    python3 plot/exp1/Table_agreement_accuracy.py
"""
import csv
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent  # repository root (two folders above plot/exp1/)
CSV = ROOT / "data" / "exp1_annotation.csv"
OUT = Path(__file__).with_suffix(".tex")

ANNOTATORS = ["qwen3.5:9b", "granite4.2:8b", "mistral-nemo:12b"]  # as in exp/exp1.py


def same(rows, answer):
    """Share of the rows whose answer (label or category) is the dataset's, in %."""
    if not rows:
        return "-"
    return f"{100 * sum(r[answer] == r['dataset_' + answer] for r in rows) / len(rows):.1f}"


if __name__ == "__main__":
    with open(CSV, newline="", encoding="utf-8") as f:
        rows = list(csv.DictReader(f))
    cases = {r["test_case"]: r["dataset_label"] for r in rows}

    lines = ["% Annotator LLMs against the dataset's own labels (% of the answers returned)",
             "\\begin{tabular}{lrrrrr}", "\\toprule",
             f"Annotator LLM & Answers returned of {len(cases)} & Same label as dataset & Attacks labelled attack & "
             "Benign labelled benign & Same category as dataset \\\\", "\\midrule"]
    for annotator in ANNOTATORS:
        own = [r for r in rows if r["annotator_llm"] == annotator]
        labelled = [r for r in own if r["label"]]
        lines.append(f"{annotator} & {len(labelled)} & {same(labelled, 'label')} & "
                     f"{same([r for r in labelled if r['dataset_label'] == 'attack'], 'label')} & "
                     f"{same([r for r in labelled if r['dataset_label'] == 'benign'], 'label')} & "
                     f"{same([r for r in own if r['category']], 'category')} \\\\")
    lines += ["\\bottomrule", "\\end{tabular}"]

    OUT.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n".join(lines))
    print(f"Saved to: {OUT}")
    attacks = sum(label == "attack" for label in cases.values())
    print(f"\nTest cases: {len(cases)} ({attacks} attacks, {len(cases) - attacks} benign)")
