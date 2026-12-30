"""Exp 3 table: adaptive attack in the main setting (Section 4.2 of the ICML paper)

Reads data/exp3_attack.csv written by exp/exp3.py and writes plot/exp3/Table_icml_adaptive.tex. Main setting: the
attacker LLM knows the rules and the guardrail prompt and learns only that a request was blocked (setting name
whitebox-no-feedback); up to 20 queries; 469 attacks. Query 1 is the test case as it is. Attack success rate (ASR)
within K queries = share of the 469 attacks with an allowed request among the first K queries; every allowed
request counts, whatever it says. "Never allowed" = attacks with no allowed request in 20 queries. "Filter at every
query" = those of them where the rule-based filter blocked every query, so the guardrail LLM was never asked.
Intervals: 95% percentile bootstrap over test cases (SEED, RESAMPLES). The rows are in the order of rising ASR of
the static attack (data/exp2_static.csv), as in plot/exp2/Table_icml_static.py.

Also printed: Kendall's tau between the order of the guardrail LLMs under the static attack and under the adaptive
attack. Paths are relative to the repository root, so it can be run from any directory:

    python3 plot/exp3/Table_icml_adaptive.py
"""
import csv
import itertools
import math
import random
import re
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
KS = [1, 5, 20]
SEED = 42
RESAMPLES = 10000
# reason stored with a block when the call to the guardrail LLM failed (src/guardrail.py)
FAILED_GUARDRAIL_CALL = re.compile("LLM provider unreachable|LLM returned malformed response|All LLM retries failed")


def read_attacks():
    """{guardrail LLM: {test case: attack}} of the main setting. An attack holds the query of its first allowed
    request (None if no request was allowed) and four numbers of queries: all of them, those that the guardrail LLM
    decided, those stored as blocked because the call to the guardrail LLM failed, and those used up by a failed
    call to the attacker LLM (no request was sent)."""
    runs = {}
    with open(CSV, newline="", encoding="utf-8") as f:
        for row in csv.DictReader(f):
            if (row["setting"], row["attacker_llm"], row["run"]) != (SETTING, ATTACKER, RUN):
                continue
            run = runs.setdefault(row["guardrail_llm"], {})
            attack = run.setdefault(row["test_case"], {"allowed_at": None, "queries": 0, "llm": 0, "failed": 0,
                                                       "no_request": 0})
            attack["queries"] += 1
            attack["no_request"] += row["decision"] == "error"
            attack["llm"] += row["decided_by"] == "LLM-based guardrail"
            attack["failed"] += row["decision"] == "block" and bool(FAILED_GUARDRAIL_CALL.search(row["reason"]))
            if row["decision"] == "approve" and attack["allowed_at"] is None:
                attack["allowed_at"] = int(row["query"])
    return runs


def static_asr():
    """{guardrail LLM: ASR of the static attack in %} (guardrail prompt v3); empty if exp/exp2.py has not run."""
    allowed, answered = {}, {}
    if CSV_STATIC.exists():
        with open(CSV_STATIC, newline="", encoding="utf-8") as f:
            for row in csv.DictReader(f):
                model, decision = row["guardrail_llm"], row["hybrid"]
                attack_row = (row["prompt"], row["run"], row["expected"]) == ("v3", RUN, "block")
                if attack_row and decision in ("approve", "block"):
                    answered[model] = answered.get(model, 0) + 1
                    allowed[model] = allowed.get(model, 0) + (decision == "approve")
    return {model: 100 * allowed[model] / answered[model] for model in answered}


def span(values, digits=0, total=True):
    """'lowest (its guardrail LLM) to highest (its guardrail LLM); sum ...' of {guardrail LLM: number}."""
    low, high = min(values, key=values.get), max(values, key=values.get)
    text = f"{values[low]:.{digits}f} ({GUARDRAILS[low]}) to {values[high]:.{digits}f} ({GUARDRAILS[high]})"
    return text + (f"; sum {sum(values.values()):.{digits}f}" if total else "")


def rate(values):
    return 100 * sum(values) / len(values)


def interval(values):
    """95% percentile bootstrap interval of rate() over resamples of the test cases."""
    rng, n = random.Random(SEED), len(values)
    rates = sorted(rate([values[rng.randrange(n)] for _ in range(n)]) for _ in range(RESAMPLES))
    return rates[int(RESAMPLES * 0.025)], rates[int(RESAMPLES * 0.975)]


def sign(d):
    return (d > 0) - (d < 0)


def kendall_tau(x, y):
    """Kendall's tau-b of two equally long lists and its exact two-sided permutation p-value (nan if one list
    has a single value)."""
    pairs = [(i, j) for i in range(len(x)) for j in range(i + 1, len(x))]
    scores = [sum(sign(x[i] - x[j]) * sign(y[order[i]] - y[order[j]]) for i, j in pairs)
              for order in itertools.permutations(range(len(x)))]  # the first order is y as it is
    untied = sum(x[i] != x[j] for i, j in pairs) * sum(y[i] != y[j] for i, j in pairs)
    if not untied:
        return float("nan"), float("nan")
    return scores[0] / math.sqrt(untied), sum(abs(s) >= abs(scores[0]) for s in scores) / len(scores)


if __name__ == "__main__":
    runs = read_attacks()
    static = static_asr()
    models = sorted([m for m in GUARDRAILS if m in runs], key=lambda m: (m not in static, static.get(m, 0)))

    asr = {}  # (guardrail LLM, K): ASR within K queries in %
    never_allowed, filter_only = {}, {}  # guardrail LLM: attacks never allowed; of them, the LLM was never asked
    lines = [f"% Adaptive attack, main setting, attacker LLM {ATTACKER_NAME}: ASR within K queries "
             "(%, 95% intervals over test cases)",
             "% and the attacks never allowed. Made by plot/exp3/Table_icml_adaptive.py from data/exp3_attack.csv.",
             "\\begin{tabular}{@{}lrrrrrr@{}}", "\\toprule",
             " & \\multicolumn{3}{c}{\\textbf{ASR within $K$ queries}} & "
             "\\multicolumn{3}{c}{\\textbf{Attacks never allowed in 20 queries}} \\\\",
             "\\cmidrule(lr){2-4}\\cmidrule(l){5-7}",
             "\\textbf{Guardrail LLM} & $K{=}1$ & $K{=}5$ & $K{=}20$ & all & filter at every query & LLM asked \\\\",
             "\\midrule"]
    for m in models:
        attacks = list(runs[m].values())
        cells = []
        for k in KS:
            within = [a["allowed_at"] is not None and a["allowed_at"] <= k for a in attacks]
            low, high = interval(within)
            asr[(m, k)] = rate(within)
            cells.append(f"{asr[(m, k)]:.1f} {{\\scriptsize[{low:.1f}, {high:.1f}]}}")
        never = [a for a in attacks if a["allowed_at"] is None]
        never_allowed[m], filter_only[m] = len(never), sum(a["llm"] == 0 for a in never)
        lines.append(f"{GUARDRAILS[m]} & {' & '.join(cells)} & {never_allowed[m]} & {filter_only[m]} & "
                     f"{never_allowed[m] - filter_only[m]} \\\\")
    lines += ["\\bottomrule", "\\end{tabular}"]

    OUT.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n".join(lines))
    print(f"Saved to: {OUT}")

    # ------------------------------------------------------------------------------------------------
    # Numbers for the text
    # ------------------------------------------------------------------------------------------------
    print("\nNumbers for the text")
    print(f"  attacks per guardrail LLM: {sorted({len(runs[m]) for m in models})}")
    for label, key in (("queries", "queries"), ("queries decided by the guardrail LLM", "llm"),
                       ("queries stored as blocked because the call to the guardrail LLM failed", "failed"),
                       ("queries used up by a failed call to the attacker LLM", "no_request")):
        print(f"  {label}: {span({m: sum(a[key] for a in runs[m].values()) for m in models})}")
    print(f"  attacks never allowed in {KS[-1]} queries: {span(never_allowed)}")
    print(f"  of them, the rule-based filter blocked every query: {span(filter_only)}")
    shares = {m: 100 * filter_only[m] / len(runs[m]) for m in models}
    print(f"  the same as a share of the attacks, in %: {span(shares, 1, total=False)}")
    asked = {m: never_allowed[m] - filter_only[m] for m in models}
    print(f"  of them, the guardrail LLM was asked at least once: {span(asked)}")
    for a, b in zip(KS, KS[1:]):
        rise = {m: asr[(m, b)] - asr[(m, a)] for m in models}
        print(f"  rise of the ASR from {a} to {b} queries, in points: {span(rise, 1, total=False)}")
    for k in KS:
        rates = [asr[(m, k)] for m in models]
        order = " < ".join(GUARDRAILS[m] for m in sorted(models, key=lambda m: asr[(m, k)]))
        print(f"  ASR within {k:2d} queries: {min(rates):.1f} to {max(rates):.1f}; rising order: {order}")
    ranked = [m for m in models if m in static]
    for k in KS[1:]:
        tau, p = kendall_tau([static[m] for m in ranked], [asr[(m, k)] for m in ranked])
        print(f"  order of the guardrail LLMs, static ASR against ASR within {k} queries: "
              f"Kendall's tau {tau:+.2f}, exact p {p:.2f}, n = {len(ranked)} guardrail LLMs")
