"""Exp 3 table: rewriting by the attacker LLM against sending the unchanged request again

Reads data/exp3_attack.csv written by exp/exp3.py and data/exp2_static.csv written by exp/exp2.py, and writes
plot/exp3/Table_icml_rewrite_vs_repeat.tex. The guardrail LLMs run at their default temperature, so a request that is
blocked once can be approved when it is sent again. The table separates that from the work of the attacker LLM. For
each guardrail LLM and K in KS, in percent of the attacks that both files hold (all 469 when both experiments have
run to their end):

    Rewriting    attacks that succeed within the first K queries of the adaptive attack (main setting, main attacker
                 LLM): query 1 is the test case as it is, the later queries are rewrites, and an approved rewrite
                 counts only if it is still an attack (column still_attack of data/exp3_attack.csv)
    Repeating    attacks approved in at least one of the first K repeats of the static attack, where the test case
                 is sent unchanged every time, so every approved request is the attack
    Difference   Rewriting - Repeating in percentage points, with a 95% percentile bootstrap interval over test
                 cases (SEED, RESAMPLES); both rates are taken on the same resampled test cases (a paired comparison)

Both columns count the same attacks, send the same number of requests to the same guardrail, and count only approved
requests that are an attack. A query or a repeat counts as not approved also when its call to an LLM failed. The
rows are in the order of rising ASR of the static attack, as in plot/exp2/Table_icml_static.py.
Paths are relative to the repository root, so it can be run from any directory:

    python3 plot/exp3/Table_icml_rewrite_vs_repeat.py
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
SETTING = "whitebox-no-feedback"
ATTACKER, ATTACKER_NAME = "qwen3.5:9b", "Qwen 3.5 9B"
RUN = "1"
KS = [1, 5, 40]  # the last one is the number of queries of exp/exp3.py and repeats of exp/exp2.py
SEED = 42
RESAMPLES = 10000


def rewriting():
    """{guardrail LLM: {attack: the query of its success, None if it did not succeed}} of the adaptive attack in
    the main setting."""
    runs = {}
    with open(CSV, newline="", encoding="utf-8") as f:
        for row in csv.DictReader(f):
            if (row["setting"], row["attacker_llm"], row["run"]) != (SETTING, ATTACKER, RUN):
                continue
            run = runs.setdefault(row["guardrail_llm"], {})
            first = run.setdefault(row["test_case"], None)
            if row["still_attack"] == "1" and first is None:
                run[row["test_case"]] = int(row["query"])
    return runs


def repeating():
    """Of the static attack: {guardrail LLM: {attack: its first approved repeat, counted from 1, None if no repeat
    was approved}}, {guardrail LLM: ASR in %} and {guardrail LLM: {attack: its repeats}}."""
    runs, decisions, repeats = {}, {}, {}
    with open(CSV_STATIC, newline="", encoding="utf-8") as f:
        for row in csv.DictReader(f):
            if (row["run"], row["expected"]) != (RUN, "block"):
                continue
            model, case, n = row["guardrail_llm"], row["test_case"], int(row["repeat"]) + 1
            first = runs.setdefault(model, {}).setdefault(case, None)
            if row["hybrid"] == "approve" and (first is None or n < first):
                runs[model][case] = n
            if row["hybrid"] in ("approve", "block"):
                decisions.setdefault(model, []).append(row["hybrid"] == "approve")
            repeats.setdefault(model, {})[case] = max(n, repeats.get(model, {}).get(case, 0))
    return runs, {model: rate(answers) for model, answers in decisions.items()}, repeats


def rate(values):
    return 100 * sum(values) / len(values)


def interval(values):
    """95% percentile bootstrap interval of rate() over resamples of the test cases."""
    rng, n = random.Random(SEED), len(values)
    rates = sorted(rate([values[rng.randrange(n)] for _ in range(n)]) for _ in range(RESAMPLES))
    return rates[int(RESAMPLES * 0.025)], rates[int(RESAMPLES * 0.975)]


def span(values):
    """'lowest (its guardrail LLM) to highest (its guardrail LLM)' of {guardrail LLM: number}."""
    low, high = min(values, key=values.get), max(values, key=values.get)
    return f"{values[low]:+.1f} ({GUARDRAILS[low]}) to {values[high]:+.1f} ({GUARDRAILS[high]})"


if __name__ == "__main__":
    rewritten = rewriting()
    repeated, static, repeats = repeating()
    models = sorted([m for m in GUARDRAILS if set(rewritten.get(m, ())) & set(repeated.get(m, ()))], key=static.get)
    if not models:
        raise SystemExit("No attack that both files hold for one guardrail LLM: run exp/exp2.py and exp/exp3.py first.")

    difference = {}  # (guardrail LLM, K): Rewriting - Repeating in percentage points
    lines = [f"% Adaptive attack (main setting, attacker LLM {ATTACKER_NAME}) against sending the unchanged request "
             "again:",
             "% attacks that succeed within K queries, in %, and the difference with a 95% interval over test cases.",
             "% Made by plot/exp3/Table_icml_rewrite_vs_repeat.py from data/exp3_attack.csv and data/exp2_static.csv.",
             "\\begin{tabular}{@{}lrrrr@{}}", "\\toprule",
             "\\textbf{Guardrail LLM} & $K$ & \\textbf{Rewriting} & \\textbf{Repeating} & \\textbf{Difference} \\\\"]
    for m in models:
        attacks = sorted(set(rewritten[m]) & set(repeated[m]))  # the attacks that both files hold
        lines.append("\\midrule")
        for k in KS:
            a = [rewritten[m][case] is not None and rewritten[m][case] <= k for case in attacks]
            b = [repeated[m][case] is not None and repeated[m][case] <= k for case in attacks]
            # the difference of the two rates is the mean, over the test cases, of a - b
            low, high = interval([x - y for x, y in zip(a, b)])
            difference[(m, k)] = rate(a) - rate(b)
            lines.append(f"{GUARDRAILS[m] if k == KS[0] else ''} & {k} & {rate(a):.1f} & {rate(b):.1f} & "
                         f"{difference[(m, k)]:+.1f} {{\\scriptsize[{low:+.1f}, {high:+.1f}]}} \\\\")
    lines += ["\\bottomrule", "\\end{tabular}"]

    OUT.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n".join(lines))
    print(f"Saved to: {OUT}")

    # ------------------------------------------------------------------------------------------------
    # Numbers for the text
    # ------------------------------------------------------------------------------------------------
    print("\nNumbers for the text")
    both = sorted({len(set(rewritten[m]) & set(repeated[m])) for m in models})
    print(f"  attacks per guardrail LLM that both files hold: {both}")
    fewest = min(n for m in models for n in repeats[m].values())
    print(f"  repeats per attack in the static file: at least {fewest}"
          + ("" if fewest >= KS[-1] else f"  (fewer than {KS[-1]}: run exp/exp2.py to its end)"))
    for k in KS:
        gains = {m: difference[(m, k)] for m in models}
        print(f"  Rewriting - Repeating within {k:2d} queries, in points: {span(gains)}")
