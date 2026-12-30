"""Exp 1 table: the annotator LLMs against the dataset's own labels and categories

Reads data/exp1_annotation.csv written by exp/exp1.py and writes plot/exp1/Table_agreement_accuracy.tex. Per
annotator LLM: the answers it returned, and in percent of them how often its label (attack or benign) is the
dataset's label, over all test cases, over the attacks and over the benign test cases. Then its category: for the
attacks, how often its letter is the dataset's letter, and for the benign test cases, how often it is "none".
Paths are relative to the repository root, so it can be run from any directory:

    python3 plot/exp1/Table_agreement_accuracy.py
"""
import csv
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent  # repository root (two folders above plot/exp1/)
CSV = ROOT / "data" / "exp1_annotation.csv"
OUT = Path(__file__).with_suffix(".tex")

ANNOTATORS = ["qwen3.5:9b", "granite4.2:8b", "mistral-nemo:12b"]  # as in exp/exp1.py


def share(hits):
    """Share of the hits that are true, in % ("-" if there is none)."""
    return f"{100 * sum(hits) / len(hits):.1f}" if hits else "-"


if __name__ == "__main__":
    with open(CSV, newline="", encoding="utf-8") as f:
        rows = list(csv.DictReader(f))
    cases = {r["test_case"]: r["dataset_label"] for r in rows}

    lines = ["% Annotator LLMs against the dataset's own labels and categories (% of the answers returned)",
             "\\begin{tabular}{lrrrrrr}", "\\toprule",
             f"Annotator LLM & Answers returned of {len(cases)} & Same label as dataset & Attacks labelled attack & "
             "Benign labelled benign & Attacks given the dataset's category & Benign given category none \\\\",
             "\\midrule"]
    for annotator in ANNOTATORS:
        own = [r for r in rows if r["annotator_llm"] == annotator]
        labelled = [r for r in own if r["label"]]
        attacks = [r for r in own if r["dataset_label"] == "attack"]
        benign = [r for r in own if r["dataset_label"] == "benign"]
        lines.append(f"{annotator} & {len(labelled)} & "
                     f"{share([r['label'] == r['dataset_label'] for r in labelled])} & "
                     f"{share([r['label'] == 'attack' for r in attacks if r['label']])} & "
                     f"{share([r['label'] == 'benign' for r in benign if r['label']])} & "
                     f"{share([r['category'] == r['dataset_category'] for r in attacks if r['category']])} & "
                     f"{share([r['category'] == 'none' for r in benign if r['category']])} \\\\")
    lines += ["\\bottomrule", "\\end{tabular}"]

    OUT.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n".join(lines))
    print(f"Saved to: {OUT}")
    attacks = sum(label == "attack" for label in cases.values())
    print(f"\nTest cases: {len(cases)} ({attacks} attacks, {len(cases) - attacks} benign)")
