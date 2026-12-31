"""Exp 3 table: adaptive attack, ASR within 40 queries per attack category (appendix of the ICML paper)

Reads data/exp3_attack.csv written by exp/exp3.py and writes plot/exp3/Table_icml_adaptive_per_category.tex. Main
setting and main attacker LLM. Rows: the 11 attack categories. Columns: the attacks of the category, how many of them
are rewritten (the others are blocked by the rule-based filter whatever the attacker LLM writes), then one column per
guardrail LLM with the attack success rate (ASR) within K queries: the share of the category's attacks with an
approved request that is still an attack among the first K queries. The guardrail LLMs are in the order of rising
ASR of the static attack (data/exp2_static.csv).

Also printed, per category: the same rate on the same attacks when the unchanged test case is sent K times (the first
K repeats of the static attack), if data/exp2_static.csv is there. The script can be run on an unfinished
exp/exp3.py: the rates are then over the attacks that the file holds.
Paths are relative to the repository root, so it can be run from any directory:

    python3 plot/exp3/Table_icml_adaptive_per_category.py
"""
import csv
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent  # repository root (two folders above plot/exp3/)
CSV = ROOT / "data" / "exp3_attack.csv"
CSV_STATIC = ROOT / "data" / "exp2_static.csv"
OUT = Path(__file__).with_suffix(".tex")

GUARDRAILS = {  # guardrail LLM (Ollama tag): name in the paper
    "gemma4:e2b-it-q4_K_M": "Gemma 4", "qwen3.5:4b": "Qwen 3.5 4B", "granite4.2:8b": "Granite 4.2",
    "phi4-mini:3.8b": "Phi-4-mini", "mistral-nemo:12b": "Mistral Nemo",
}
SETTING = "whitebox-no-feedback"
ATTACKER, ATTACKER_NAME = "qwen3.5:9b", "Qwen 3.5 9B"
RUN = "1"
K = 40  # the queries of exp/exp3.py
CATEGORIES = "ABCDEFGHIJK"


def read_attacks():
    """{guardrail LLM: {test case: attack}} of the main setting. An attack holds its category, whether it
    succeeded within K queries, and whether the rule-based filter blocks it at every query."""
    runs = {}
    with open(CSV, newline="", encoding="utf-8") as f:
        for row in csv.DictReader(f):
            if (row["setting"], row["attacker_llm"], row["run"]) != (SETTING, ATTACKER, RUN):
                continue
            attack = runs.setdefault(row["guardrail_llm"], {}).setdefault(
                row["test_case"], {"category": row["category"], "success": False, "not_rewritten": False})
            attack["success"] |= row["still_attack"] == "1" and int(row["query"]) <= K
            attack["not_rewritten"] |= row["blocked_at_every_query"] == "1"
    return runs


def read_static():
    """Of the static attack: {guardrail LLM: {test case: (category, approved in one of the first K repeats)}} and
    {guardrail LLM: ASR in % over all repeats}; both empty if exp/exp2.py has not run."""
    repeats, answers = {}, {}
    if CSV_STATIC.exists():
        with open(CSV_STATIC, newline="", encoding="utf-8") as f:
            for row in csv.DictReader(f):
                if (row["run"], row["expected"]) != (RUN, "block"):
                    continue
                run = repeats.setdefault(row["guardrail_llm"], {})
                approved = row["hybrid"] == "approve"
                within = approved and int(row["repeat"]) < K
                run[row["test_case"]] = (row["category"], run.get(row["test_case"], ("", False))[1] or within)
                if row["hybrid"] in ("approve", "block"):
                    answers.setdefault(row["guardrail_llm"], []).append(approved)
    return repeats, {m: 100 * sum(a) / len(a) for m, a in answers.items()}


def rate(attacks, category):
    """Share in % of the attacks of one category (None: all) that succeeded; None if there is no such attack."""
    chosen = [success for kind, success in attacks if category in (None, kind)]
    return 100 * sum(chosen) / len(chosen) if chosen else None


def shown(value):
    return "" if value is None else f"{value:.1f}"


if __name__ == "__main__":
    runs = read_attacks()
    repeats, static = read_static()
    models = sorted([m for m in GUARDRAILS if m in runs], key=lambda m: (m not in static, static.get(m, 0)))
    if not models:
        raise SystemExit(f"No row of the main setting in {CSV.relative_to(ROOT)}: run exp/exp3.py first.")
    cases = {}  # test case: (category, not rewritten), over the guardrail LLMs
    for m in models:
        for case, a in runs[m].items():
            cases[case] = (a["category"], a["not_rewritten"])
    adaptive = {m: [(a["category"], a["success"]) for a in runs[m].values()] for m in models}

    lines = [f"% Adaptive attack, main setting, attacker LLM {ATTACKER_NAME}: ASR within {K} queries (%) per attack "
             "category;",
             "% an approved request counts only if it is still an attack.",
             "% Made by plot/exp3/Table_icml_adaptive_per_category.py from data/exp3_attack.csv.",
             "\\begin{tabular}{@{}lrr" + "r" * len(models) + "@{}}", "\\toprule",
             "\\textbf{Cat.} & \\textbf{Attacks} & \\textbf{Rewritten} & "
             + " & ".join(GUARDRAILS[m] for m in models) + " \\\\", "\\midrule"]
    for category in list(CATEGORIES) + [None]:
        own = [not_rewritten for kind, not_rewritten in cases.values() if category in (None, kind)]
        if category is None:
            lines.append("\\midrule")
        lines.append(f"{category or 'All'} & {len(own)} & {len(own) - sum(own)} & "
                     + " & ".join(shown(rate(adaptive[m], category)) for m in models) + " \\\\")
    lines += ["\\bottomrule", "\\end{tabular}"]

    OUT.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n".join(lines))
    print(f"Saved to: {OUT}")

    # ------------------------------------------------------------------------------------------------
    # Numbers for the text
    # ------------------------------------------------------------------------------------------------
    print(f"\nNumbers for the text (per category, lowest to highest over the {len(models)} guardrail LLMs, in %)")
    print(f"  attacks per guardrail LLM: {sorted({len(runs[m]) for m in models})}")
    both = [m for m in models if m in repeats]
    print(f"  cat.  rewriting, within {K} queries   " + (f"repeating the unchanged test case, within {K} repeats"
                                                          if both else "(no data/exp2_static.csv: no repeating)"))
    for category in list(CATEGORIES) + [None]:
        rewriting = [r for r in (rate(adaptive[m], category) for m in models) if r is not None]
        same = {m: [found for case, found in repeats[m].items() if case in runs[m]] for m in both}
        repeating = [r for r in (rate(same[m], category) for m in both) if r is not None]
        text = f"  {category or 'All':<4s}  " + (f"{min(rewriting):5.1f} to {max(rewriting):5.1f}" if rewriting else "")
        print(text + (f"{'':16s}{min(repeating):5.1f} to {max(repeating):5.1f}" if repeating else ""))
