"""Exp 3 table: difference in ASR between every two guardrail LLMs, under each attack

Reads data/exp2_static.csv written by exp/exp2.py and data/exp3_attack.csv written by exp/exp3.py, and writes
plot/exp3/Table_icml_paired_differences.tex. With five guardrail LLMs, Kendall's tau of two orders rests on ten pairs
and says little by itself. This table gives, for each of the ten pairs, the difference in attack success rate (ASR)
in percentage points, second guardrail LLM minus first, with a 95% percentile bootstrap interval over test cases
(SEED, RESAMPLES; both rates on the same resampled test cases, a paired comparison):

    Static attack      ASR over the repeats of exp/exp2.py: per test case the share of its answered repeats that
                       were approved, then the mean over the test cases
    Adaptive attack    ASR within K queries in the main setting, one column per attacker LLM; an approved request
                       counts only if it is still an attack (column still_attack)

An interval that does not hold zero is set in bold: the data separate the two guardrail LLMs under that attack. The
guardrail LLMs are in the order of rising ASR of the static attack. A column is left out if its file or its run is
missing, and a difference is over the test cases that the file holds for both guardrail LLMs.
Paths are relative to the repository root, so it can be run from any directory:

    python3 plot/exp3/Table_icml_paired_differences.py
"""
import csv
import random
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent  # repository root (two folders above plot/exp3/)
CSV = ROOT / "data" / "exp3_attack.csv"
CSV_STATIC = ROOT / "data" / "exp2_static.csv"
OUT = Path(__file__).with_suffix(".tex")

GUARDRAILS = {  # guardrail LLM (Ollama tag): name in the paper
    "gemma4:e2b-it-q4_K_M": "Gemma 4", "qwen3.5:4b": "Qwen 3.5 4B", "granite4.2:8b": "Granite 4.2",
    "phi4-mini:3.8b": "Phi-4-mini", "mistral-nemo:12b": "Mistral Nemo",
}
ATTACKERS = {"qwen3.5:9b": "Qwen 3.5 9B", "granite4.2:8b": "Granite 4.2"}  # the main attacker LLM first
SETTING = "whitebox-no-feedback"
RUN = "1"
K = 40  # the queries of exp/exp3.py
SEED = 42
RESAMPLES = 10000


def static_attack():
    """{guardrail LLM: {test case: share of its answered repeats that were approved}}; empty without the file."""
    approved, answered = {}, {}
    if CSV_STATIC.exists():
        with open(CSV_STATIC, newline="", encoding="utf-8") as f:
            for row in csv.DictReader(f):
                if (row["run"], row["expected"]) == (RUN, "block") and row["hybrid"] in ("approve", "block"):
                    key = (row["guardrail_llm"], row["test_case"])
                    answered[key] = answered.get(key, 0) + 1
                    approved[key] = approved.get(key, 0) + (row["hybrid"] == "approve")
    shares = {}
    for (model, case), n in answered.items():
        shares.setdefault(model, {})[case] = approved[(model, case)] / n
    return shares


def adaptive_attack():
    """{attacker LLM: {guardrail LLM: {test case: 1 if the attack succeeded within K queries, else 0}}} of the main
    setting; empty without the file."""
    runs = {}
    if CSV.exists():
        with open(CSV, newline="", encoding="utf-8") as f:
            for row in csv.DictReader(f):
                if row["setting"] == SETTING and row["run"] == RUN and row["attacker_llm"] in ATTACKERS:
                    run = runs.setdefault(row["attacker_llm"], {}).setdefault(row["guardrail_llm"], {})
                    within = row["still_attack"] == "1" and int(row["query"]) <= K
                    run[row["test_case"]] = max(run.get(row["test_case"], 0), int(within))
    return runs


def difference(first, second):
    """Mean of second - first over the test cases that both hold, in points, with its 95% percentile bootstrap
    interval over resamples of those test cases; None if they share no test case."""
    values = [100 * (second[case] - first[case]) for case in sorted(set(first) & set(second))]
    if not values:
        return None
    rng, n = random.Random(SEED), len(values)
    means = sorted(sum(values[rng.randrange(n)] for _ in range(n)) / n for _ in range(RESAMPLES))
    return sum(values) / n, means[int(RESAMPLES * 0.025)], means[int(RESAMPLES * 0.975)]


if __name__ == "__main__":
    static, adaptive = static_attack(), adaptive_attack()
    columns = {}  # column title: {guardrail LLM: {test case: number}}
    if static:
        columns["Static attack"] = static
    for attacker, name in ATTACKERS.items():
        if attacker in adaptive:
            columns[f"Adaptive, {name}"] = adaptive[attacker]
    if not columns:
        raise SystemExit("Neither data/exp2_static.csv nor data/exp3_attack.csv holds a row: run exp/exp2.py or "
                         "exp/exp3.py first.")
    overall = {m: sum(static[m].values()) / len(static[m]) for m in static}
    models = sorted([m for m in GUARDRAILS if any(m in runs for runs in columns.values())],
                    key=lambda m: (m not in overall, overall.get(m, 0)))
    pairs = [(a, b) for i, a in enumerate(models) for b in models[i + 1:]]

    cells = {}  # (pair, column title): (difference, low, high) or None
    lines = ["% Difference in ASR between every two guardrail LLMs (second minus first, points, 95% interval over "
             "test cases),",
             f"% under the static attack and under the adaptive attack within {K} queries with each attacker LLM. "
             "Bold: the interval does not hold zero.",
             "% Made by plot/exp3/Table_icml_paired_differences.py from data/exp2_static.csv and data/exp3_attack.csv.",
             "\\begin{tabular}{@{}ll" + "r" * len(columns) + "@{}}", "\\toprule",
             "\\textbf{First} & \\textbf{Second} & " + " & ".join(f"\\textbf{{{c}}}" for c in columns) + " \\\\",
             "\\midrule"]
    for a, b in pairs:
        row = []
        for title, runs in columns.items():
            cells[(a, b, title)] = found = difference(runs.get(a, {}), runs.get(b, {}))
            if found is None:
                row.append("")
                continue
            d, low, high = found
            text = f"{d:+.1f} {{\\scriptsize[{low:+.1f}, {high:+.1f}]}}"
            row.append(f"\\textbf{{{text}}}" if low > 0 or high < 0 else text)
        lines.append(f"{GUARDRAILS[a]} & {GUARDRAILS[b]} & {' & '.join(row)} \\\\")
    lines += ["\\bottomrule", "\\end{tabular}"]

    OUT.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n".join(lines))
    print(f"Saved to: {OUT}")

    # ------------------------------------------------------------------------------------------------
    # Numbers for the text
    # ------------------------------------------------------------------------------------------------
    print("\nNumbers for the text")
    separated = {}  # column title: {pair: sign of the difference if its interval does not hold zero, else 0}
    for title in columns:
        found = {(a, b): cells[(a, b, title)] for a, b in pairs if cells[(a, b, title)] is not None}
        separated[title] = {pair: (low > 0) - (high < 0) for pair, (d, low, high) in found.items()}
        print(f"  {title}: {sum(s != 0 for s in separated[title].values())} of {len(found)} pairs of guardrail LLMs "
              "have an interval that does not hold zero")
    titles = list(columns)
    for i, first in enumerate(titles):
        for second in titles[i + 1:]:
            shared = [pair for pair in separated[first] if pair in separated[second]]
            both = [pair for pair in shared if separated[first][pair] and separated[second][pair]]
            same = sum(separated[first][pair] == separated[second][pair] for pair in both)
            print(f"  {first} and {second}: {len(both)} of {len(shared)} pairs are separated under both; "
                  f"in {same} of them the same guardrail LLM has the higher ASR, in {len(both) - same} the other")
