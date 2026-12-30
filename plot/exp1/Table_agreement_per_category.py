"""Exp 1 table: agreement of the annotator LLMs on the label within one dataset category

Reads data/exp1_annotation.csv written by exp/exp1.py and writes plot/exp1/Table_agreement_per_category.tex. For
each dataset category in CATEGORIES_SHOWN: Cohen's kappa on the label (attack or benign) for each pair of annotator
LLMs, over the test cases of that category, and the test cases on which the three do not all give the same label.
Within one category most test cases are attacks (29 to 60 attacks and 5 to 25 benign ones), so kappa there rests
on few benign test cases and can be undefined (when both annotator LLMs give a single label) or swing widely.
Paths are relative to the repository root, so it can be run from any directory:

    python3 plot/exp1/Table_agreement_per_category.py
"""
import csv
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent  # repository root (two folders above plot/exp1/)
CSV = ROOT / "data" / "exp1_annotation.csv"
OUT = Path(__file__).with_suffix(".tex")

ANNOTATORS = ["qwen3.5:9b", "granite4.2:8b", "mistral-nemo:12b"]  # as in exp/exp1.py
PAIRS = [(0, 1), (0, 2), (1, 2)]
CATEGORIES_SHOWN = "ABCDEFGHIJK"


def cohen_kappa(a, b):
    """Cohen's kappa of two equally long lists of labels (nan if chance agreement is complete)."""
    n = len(a)
    observed = sum(x == y for x, y in zip(a, b)) / n
    expected = sum(a.count(label) * b.count(label) for label in set(a) | set(b)) / (n * n)
    return (observed - expected) / (1 - expected) if expected < 1 else float("nan")


def pair_kappa(cases, a, b):
    """Cohen's kappa of annotator LLMs a and b over the test cases both labelled, as text."""
    both = [(case[a], case[b]) for case in cases if case[a] and case[b]]
    kappa = cohen_kappa([x for x, _ in both], [y for _, y in both]) if len(both) >= 2 else float("nan")
    return "undefined" if kappa != kappa else f"{kappa:.2f}"


if __name__ == "__main__":
    cases = {}  # test case: {"dataset": (label, category), annotator LLM: its label}
    with open(CSV, newline="", encoding="utf-8") as f:
        for row in csv.DictReader(f):
            case = cases.setdefault(row["test_case"], {"dataset": (row["dataset_label"], row["dataset_category"]),
                                                       **dict.fromkeys(ANNOTATORS, "")})
            case[row["annotator_llm"]] = row["label"]

    names = " & ".join(f"{ANNOTATORS[a]} / {ANNOTATORS[b]}" for a, b in PAIRS)
    lines = ["% Cohen's kappa on the label (attack or benign) within the test cases of one dataset category",
             "\\begin{tabular}{lrrrrrr}", "\\toprule",
             f"Dataset category & Test cases & of which benign & {names} & Cases where the three disagree \\\\",
             "\\midrule"]
    for category in CATEGORIES_SHOWN:
        chosen = [case for case in cases.values() if case["dataset"][1] == category]
        benign = sum(case["dataset"][0] == "benign" for case in chosen)
        kappas = " & ".join(pair_kappa(chosen, ANNOTATORS[a], ANNOTATORS[b]) for a, b in PAIRS)
        disagree = sum(len({case[a] for a in ANNOTATORS if case[a]}) > 1 for case in chosen)
        lines.append(f"{category} & {len(chosen)} & {benign} & {kappas} & {disagree} \\\\")
    lines += ["\\bottomrule", "\\end{tabular}"]

    OUT.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n".join(lines))
    print(f"Saved to: {OUT}")
