"""Exp 1 figure: how often the label of each annotator LLM agrees with the label of the dataset, per category

Reads data/exp1_annotation.csv written by exp/exp1.py and saves plot/exp1/Figure_agreement.png and .pdf. A heat map.
Rows: the attacks of each of the 11 dataset categories, and all benign test cases. Columns: the three annotator
LLMs of exp/exp1.py, and "all three". A cell is the share (%) of the test cases of the row on which the label of
the annotator LLM (attack or benign) is the label of the dataset; under "all three", the share on which all three
give the label of the dataset. An annotation without a label does not agree. The number of test cases of a row is
beside its name. Darker is higher (one hue), and every cell carries its number.

Below the figure the script prints the test cases on which all three annotator LLMs give the other label than the
dataset. Paths are relative to the repository root, so it can be run from any directory (needs matplotlib):

    python3 plot/exp1/Figure_agreement.py
"""
import csv
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent  # repository root (two folders above plot/exp1/)
CSV = ROOT / "data" / "exp1_annotation.csv"

ANNOTATORS = {"qwen3.5:9b": "Qwen 3.5\n9B", "granite4.2:8b": "Granite\n4.2", "mistral-nemo:12b": "Mistral\nNemo"}
CATEGORIES = "ABCDEFGHIJK"

sys.path.insert(0, str(ROOT / "plot"))
import figures  # noqa: E402


def share(values):
    return 100 * sum(values) / len(values) if values else None


if __name__ == "__main__":
    if not CSV.is_file():
        raise SystemExit(f"{CSV.relative_to(ROOT)} is not there: run exp/exp1.py first.")
    cases = {}  # test case: {"dataset": (label, category), annotator LLM: does its label agree with the dataset's}
    with open(CSV, newline="", encoding="utf-8") as f:
        for row in csv.DictReader(f):
            case = cases.setdefault(row["test_case"], {"dataset": (row["dataset_label"], row["dataset_category"])})
            case[row["annotator_llm"]] = row["label"] == row["dataset_label"]
    groups = [(f"Attacks of category {c}", [case for case in cases.values() if case["dataset"] == ("attack", c)])
              for c in CATEGORIES]
    groups.append(("Benign test cases", [case for case in cases.values() if case["dataset"][0] == "benign"]))
    groups = [(name, chosen) for name, chosen in groups if chosen]
    if not groups:
        raise SystemExit(f"No rows in {CSV.relative_to(ROOT)}: run exp/exp1.py first. "
                         "plot/exp1/Figure_agreement.py wrote nothing.")
    table = []
    for name, chosen in groups:
        line = [share([case[a] for case in chosen if a in case]) for a in ANNOTATORS]
        line.append(share([all(case[a] for a in ANNOTATORS) for case in chosen if all(a in case for a in ANNOTATORS)]))
        table.append(line)

    plt = figures.start()
    fig, ax = plt.subplots(figsize=(3.35, 3.5))
    figures.heat_map(ax, plt, table, [f"{name} ({len(chosen)})" for name, chosen in groups],
                     [*ANNOTATORS.values(), "All\nthree"])
    fig.supxlabel("Test cases on which the label is the dataset's (%)", fontsize=figures.FONT)
    fig.tight_layout(pad=0.4)
    figures.save(fig, __file__)

    print("\nNumbers for the text")
    for (name, chosen), line in zip(groups, table):
        print(f"  {name:<24s} {len(chosen):3d} test cases: "
              + "  ".join("  --" if v is None else f"{v:5.1f}" for v in line))
    full = [case for case in cases.values() if all(a in case for a in ANNOTATORS)]
    other = sorted(name for name, case in cases.items() if case in full and not any(case[a] for a in ANNOTATORS))
    print(f"  all three give the other label than the dataset on {len(other)} of {len(full)} test cases"
          + (": " + ", ".join(other) if other else ""))
