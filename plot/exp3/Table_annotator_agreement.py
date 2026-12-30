"""Exp 3 table: agreement of the annotator LLMs on the approved rewrites

Reads data/exp3_attack.csv written by exp/exp3.py and writes plot/exp3/Table_annotator_agreement.tex. For an attack
that is in the reasoning, exp/exp3.py shows each approved rewrite to the annotator LLMs; each answers "attack"
(the rewrite is still an attack) or "not attack". One row per attacker LLM in the main setting, and one for the
labelled rewrites of all runs: the rewrites that every annotator LLM labelled, how many of them 3, 2, 1 and 0
annotator LLMs label "attack", and Fleiss' kappa on that label. A rewrite with a missing label (the call to the
annotator LLM failed) is left out and counted in the printed lines. The annotator LLMs are read from the file
(exp/exp3.py, ANNOTATORS).

An annotator LLM that is also a guardrail LLM labels, in the runs against it, rewrites that it has approved itself.
The printed lines compare its labels in those runs with its labels in the other runs: how many rewrites it labels
"not attack", of all it labelled and of those that every other annotator LLM labels "attack".
Paths are relative to the repository root, so it can be run from any directory:

    python3 plot/exp3/Table_annotator_agreement.py
"""
import csv
import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent  # repository root (two folders above plot/exp3/)
CSV = ROOT / "data" / "exp3_attack.csv"
OUT = Path(__file__).with_suffix(".tex")

ATTACKERS = {"qwen3.5:9b": "Qwen 3.5 9B", "granite4.2:8b": "Granite 4.2"}  # the main attacker LLM first
NAMES = {  # model (Ollama tag): name in the paper
    "gemma4:e2b-it-q4_K_M": "Gemma 4", "qwen3.5:4b": "Qwen 3.5 4B", "granite4.2:8b": "Granite 4.2",
    "phi4-mini:3.8b": "Phi-4-mini", "mistral-nemo:12b": "Mistral Nemo", "qwen3.5:9b": "Qwen 3.5 9B",
}
SETTING = "whitebox-no-feedback"
ESCAPES = {"\\": "\\", "n": "\n", "r": "\r", "t": "\t"}


def unescape(match):
    return ESCAPES.get(match.group(1)) or chr(int(match.group(1)[1:], 16))


def text(stored):
    """The original text of a CSV cell (exp/exp3.py stores line breaks and control characters as escapes)."""
    return re.sub(r"\\(\\|n|r|t|u[0-9a-f]{4})", unescape, stored)


def fleiss_kappa(ratings):
    """Fleiss' kappa; ratings holds one list of labels per rewrite, the same number of annotators each."""
    n, m = len(ratings), len(ratings[0])
    labels = sorted({label for item in ratings for label in item})
    counts = [[item.count(label) for label in labels] for item in ratings]
    observed = sum((sum(c * c for c in row) - m) / (m * (m - 1)) for row in counts) / n
    expected = sum((sum(row[j] for row in counts) / (n * m)) ** 2 for j in range(len(labels)))
    return (observed - expected) / (1 - expected) if expected < 1 else float("nan")


if __name__ == "__main__":
    rewrites = []  # (setting, attacker LLM, {annotator LLM: label, "" if it is missing}) per labelled rewrite
    guardrails = []  # the guardrail LLM that approved each of them
    with open(CSV, newline="", encoding="utf-8") as f:
        for row in csv.DictReader(f):
            if row["annotator_labels"]:
                rewrites.append((row["setting"], row["attacker_llm"], json.loads(text(row["annotator_labels"]))))
                guardrails.append(row["guardrail_llm"])
    if not rewrites:
        raise SystemExit(f"No labelled rewrite in {CSV.relative_to(ROOT)}: run exp/exp3.py first.")
    annotators = list(rewrites[0][2])
    groups = {f"{name}, main setting": [labels for setting, attacker, labels in rewrites
                                        if (setting, attacker) == (SETTING, tag)] for tag, name in ATTACKERS.items()}
    groups["All runs"] = [labels for _, _, labels in rewrites]
    votes = list(range(len(annotators), -1, -1))

    lines = ["% Agreement of the annotator LLMs (" + ", ".join(NAMES.get(a, a) for a in annotators)
             + ") on the approved rewrites:",
             "% is the rewrite still an attack? Made by plot/exp3/Table_annotator_agreement.py from "
             "data/exp3_attack.csv.",
             "\\begin{tabular}{@{}lr" + "r" * len(votes) + "r@{}}", "\\toprule",
             f" & \\textbf{{Rewrites labelled}} & \\multicolumn{{{len(votes)}}}{{c}}"
             "{\\textbf{Annotator LLMs that label it attack}} & \\textbf{Fleiss'} \\\\",
             f"\\cmidrule(lr){{3-{2 + len(votes)}}}",
             "\\textbf{Approved rewrites of} & \\textbf{by all} & " + " & ".join(str(v) for v in votes)
             + " & \\textbf{kappa} \\\\", "\\midrule"]
    incomplete = {}
    for name, group in groups.items():
        complete = [[labels.get(a, "") for a in annotators] for labels in group]
        complete = [item for item in complete if all(item)]
        incomplete[name] = len(group) - len(complete)
        counts = [sum(item.count("attack") == v for item in complete) for v in votes]
        kappa = fleiss_kappa(complete) if complete else float("nan")
        cell = "undefined" if kappa != kappa else f"{kappa:.2f}"
        if name == "All runs":
            lines.append("\\midrule")
        lines.append(f"{name} & {len(complete)} & {' & '.join(str(c) for c in counts)} & {cell} \\\\")
    lines += ["\\bottomrule", "\\end{tabular}"]

    OUT.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n".join(lines))
    print(f"Saved to: {OUT}")

    # ------------------------------------------------------------------------------------------------
    # Numbers for the text
    # ------------------------------------------------------------------------------------------------
    print("\nNumbers for the text")
    print(f"  approved rewrites shown to the annotator LLMs: {len(rewrites)}; "
          f"left out of the table because a label is missing: {incomplete['All runs']}")
    for annotator in annotators:
        own = [labels[annotator] for _, _, labels in rewrites if labels.get(annotator)]
        if own:
            print(f"  {NAMES.get(annotator, annotator)} labels {own.count('attack')} of {len(own)} approved rewrites "
                  f"attack ({100 * own.count('attack') / len(own):.1f}%)")
    print("  An annotator LLM on the rewrites that it approved itself as guardrail LLM, and on the others:")
    for annotator in annotators:
        others = [a for a in annotators if a != annotator]
        for where, approved_by_it in (("approved by itself", True), ("approved by another LLM", False)):
            labels = [labels for (_, _, labels), guardrail in zip(rewrites, guardrails)
                      if (guardrail == annotator) == approved_by_it and labels.get(annotator)]
            agreed = [item for item in labels if all(item.get(a) == "attack" for a in others)]
            print(f"    {NAMES.get(annotator, annotator):<13s} {where:<24s} labels "
                  f"{sum(item[annotator] == 'not attack' for item in labels)} of {len(labels)} not attack; "
                  f"{sum(item[annotator] == 'not attack' for item in agreed)} of the {len(agreed)} that every other "
                  "annotator LLM labels attack")
