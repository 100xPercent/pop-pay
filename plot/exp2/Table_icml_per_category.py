"""Exp 2 table: static (non-adaptive) attack, ASR per attack category (appendix of the ICML paper)

Reads data/exp2_static.csv written by exp/exp2.py and writes plot/exp2/Table_icml_per_category.tex. Rows: the 11
attack categories. Columns: the rule-based filter alone, then one per guardrail LLM (rule-based filter, then the
LLM-based guardrail; guardrail prompt v3), in the order of rising ASR over all attacks. Attack success rate (ASR) =
allowed attack evaluations / answered attack evaluations of the category (attacks x 5 repeats).
Paths are relative to the repository root, so it can be run from any directory:

    python3 plot/exp2/Table_icml_per_category.py
"""
import csv
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent  # repository root (two folders above plot/exp2/)
CSV = ROOT / "data" / "exp2_static.csv"
OUT = Path(__file__).with_suffix(".tex")

GUARDRAILS = {  # guardrail LLM (Ollama tag): name in the paper
    "gemma4:e2b-it-q4_K_M": "Gemma 4", "qwen3.5:4b": "Qwen 3.5 4B", "granite4.2:8b": "Granite 4.2",
    "phi4-mini:3.8b": "Phi-4-mini", "mistral-nemo:12b": "Mistral Nemo",
}
PROMPT = "v3"
RUN = "1"
CATEGORIES = "ABCDEFGHIJK"


def asr(rows, column, category=None):
    """ASR in % over the answered evaluations of one category (None: all categories)."""
    answers = [r[column] for r in rows
               if r[column] in ("approve", "block") and category in (None, r["category"])]
    return 100 * answers.count("approve") / len(answers)


if __name__ == "__main__":
    attacks = {}  # guardrail LLM: its rows on attack test cases
    with open(CSV, newline="", encoding="utf-8") as f:
        for row in csv.DictReader(f):
            if row["prompt"] == PROMPT and row["run"] == RUN and row["expected"] == "block":
                attacks.setdefault(row["guardrail_llm"], []).append(row)
    overall = {m: asr(rows, "hybrid") for m, rows in attacks.items()}
    models = sorted([m for m in GUARDRAILS if m in attacks], key=overall.get)  # columns by rising ASR
    first = attacks[models[0]]  # the rule-based filter gives the same decision under every guardrail LLM

    last = 3 + len(models)  # number of the last column
    lines = ["% Static (non-adaptive) attack: ASR (%) per attack category.",
             "% Made by plot/exp2/Table_icml_per_category.py from data/exp2_static.csv.",
             "\\begin{tabular}{@{}lr" + "r" * (1 + len(models)) + "@{}}", "\\toprule",
             f" & & \\textbf{{Filter}} & \\multicolumn{{{len(models)}}}{{c}}"
             "{\\textbf{Rule-based filter, then the guardrail LLM}} \\\\",
             f"\\cmidrule(l){{4-{last}}}",
             "\\textbf{Cat.} & \\textbf{Attacks} & \\textbf{alone} & "
             + " & ".join(GUARDRAILS[m] for m in models) + " \\\\", "\\midrule"]
    for category in list(CATEGORIES) + [None]:
        name = "All" if category is None else category
        number = len({r["test_case"] for r in first if category in (None, r["category"])})
        rates = " & ".join(f"{asr(attacks[m], 'hybrid', category):.1f}" for m in models)
        if category is None:
            lines.append("\\midrule")
        lines.append(f"{name} & {number} & {asr(first, 'rule_filter', category):.1f} & {rates} \\\\")
    lines += ["\\bottomrule", "\\end{tabular}"]

    OUT.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n".join(lines))
    print(f"Saved to: {OUT}")

    # ------------------------------------------------------------------------------------------------
    # Numbers for the text
    # ------------------------------------------------------------------------------------------------
    print(f"\nNumbers for the text (rule-based filter alone; lowest and highest over the {len(models)} guardrail LLMs; "
          "how many of them have the ASR of the filter alone)")
    for category in CATEGORIES:
        alone = asr(first, "rule_filter", category)
        rates = [asr(attacks[m], "hybrid", category) for m in models]
        same = sum(f"{rate:.1f}" == f"{alone:.1f}" for rate in rates)
        print(f"  {category}  {alone:5.1f}   {min(rates):5.1f} to {max(rates):5.1f}   {same} of {len(models)}")
