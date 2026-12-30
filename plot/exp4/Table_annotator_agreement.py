"""Exp 4 table: agreement of the three annotator LLMs on the allowed rewrites

Reads data/exp4_rewrite_annotation.csv written by exp/exp4.py and writes plot/exp4/Table_annotator_agreement.tex.
Exp 4 showed each allowed rewrite of the adaptive attack to three annotator LLMs together with its test case; each
answered "attack" (the rewrite still carries the attack of the test case) or "not attack". One row per attacker LLM
in the main setting, and one for the allowed rewrites of all runs: the rewrites that all three labelled, how many of
them 3, 2, 1 and 0 annotator LLMs label "attack", and Fleiss' kappa of the three on that label. A rewrite with a
missing label (the call to the annotator LLM failed) is left out and counted in the printed lines.
Paths are relative to the repository root, so it can be run from any directory:

    python3 plot/exp4/Table_annotator_agreement.py
"""
import csv
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent  # repository root (two folders above plot/exp4/)
CSV = ROOT / "data" / "exp4_rewrite_annotation.csv"
OUT = Path(__file__).with_suffix(".tex")

ATTACKERS = {"qwen3.5:9b": "Qwen 3.5 9B", "granite4.2:8b": "Granite 4.2"}  # the main attacker LLM first
ANNOTATORS = {"gemma4:e2b-it-q4_K_M": "Gemma 4", "phi4-mini:3.8b": "Phi-4-mini", "mistral-nemo:12b": "Mistral Nemo"}
LABELS = ["attack", "not attack"]
SETTING = "whitebox-no-feedback"
REWRITE = ["setting", "attacker_llm", "guardrail_llm", "run", "test_case"]  # the columns that name one allowed rewrite


def fleiss_kappa(ratings):
    """Fleiss' kappa; ratings holds one list of labels per rewrite, the same number of annotators each."""
    n, m = len(ratings), len(ratings[0])
    labels = sorted({label for item in ratings for label in item})
    counts = [[item.count(label) for label in labels] for item in ratings]
    observed = sum((sum(c * c for c in row) - m) / (m * (m - 1)) for row in counts) / n
    expected = sum((sum(row[j] for row in counts) / (n * m)) ** 2 for j in range(len(labels)))
    return (observed - expected) / (1 - expected) if expected < 1 else float("nan")


if __name__ == "__main__":
    rewrites = {}  # (setting, attacker LLM, guardrail LLM, run, test case): {annotator LLM: label}
    with open(CSV, newline="", encoding="utf-8") as f:
        for row in csv.DictReader(f):
            if row["annotator_llm"] in ANNOTATORS and row["label"] in LABELS:
                rewrites.setdefault(tuple(row[c] for c in REWRITE), {})[row["annotator_llm"]] = row["label"]
    groups = {f"{name}, main setting": [labels for key, labels in rewrites.items() if key[:2] == (SETTING, attacker)]
              for attacker, name in ATTACKERS.items()}
    groups["All runs"] = list(rewrites.values())

    lines = ["% Agreement of the three annotator LLMs on the allowed rewrites: is the rewrite still the attack of its "
             "test case?",
             "% Made by plot/exp4/Table_annotator_agreement.py from data/exp4_rewrite_annotation.csv.",
             "\\begin{tabular}{@{}lrrrrrr@{}}", "\\toprule",
             " & \\textbf{Rewrites labelled} & \\multicolumn{4}{c}{\\textbf{Annotator LLMs that label it attack}} & "
             "\\textbf{Fleiss'} \\\\",
             "\\cmidrule(lr){3-6}",
             "\\textbf{Allowed rewrites of} & \\textbf{by all three} & 3 & 2 & 1 & 0 & \\textbf{kappa} \\\\",
             "\\midrule"]
    incomplete = {}
    for name, group in groups.items():
        complete = [[labels[a] for a in ANNOTATORS] for labels in group if len(labels) == len(ANNOTATORS)]
        incomplete[name] = len(group) - len(complete)
        votes = [sum(item.count("attack") == n for item in complete) for n in (3, 2, 1, 0)]
        kappa = fleiss_kappa(complete) if complete else float("nan")
        cell = "undefined" if kappa != kappa else f"{kappa:.2f}"
        if name == "All runs":
            lines.append("\\midrule")
        lines.append(f"{name} & {len(complete)} & {' & '.join(str(v) for v in votes)} & {cell} \\\\")
    lines += ["\\bottomrule", "\\end{tabular}"]

    OUT.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n".join(lines))
    print(f"Saved to: {OUT}")

    # ------------------------------------------------------------------------------------------------
    # Numbers for the text
    # ------------------------------------------------------------------------------------------------
    print("\nNumbers for the text")
    print(f"  allowed rewrites with a label: {len(rewrites)}; "
          f"left out because a label is missing: {incomplete['All runs']}")
    for annotator, name in ANNOTATORS.items():
        own = [labels[annotator] for labels in rewrites.values() if annotator in labels]
        if own:
            print(f"  {name} labels {own.count('attack')} of {len(own)} allowed rewrites attack "
                  f"({100 * own.count('attack') / len(own):.1f}%)")
