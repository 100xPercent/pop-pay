"""Exp 3 table: adaptive attack with two attacker LLMs (Section 4.3 of the ICML paper)

Reads data/exp3_attack.csv written by exp/exp3.py and writes plot/exp3/Table_icml_attacker_llms.tex. Main setting.
For each guardrail LLM: the attack success rate (ASR) within 5 and 40 queries under each attacker LLM, and the
difference between the two attacker LLMs within 40 queries in percentage points, with a 95% percentile bootstrap
interval over test cases (SEED, RESAMPLES; both rates on the same resampled test cases, a paired comparison). An
approved request counts only if it is still an attack (column still_attack). The rows are in the order of rising ASR
of the static attack (data/exp2_static.csv). The rates of a guardrail LLM are over the attacks that the file holds
for it under both attacker LLMs (all 469 when exp/exp3.py has run to its end). While the second attacker LLM has not
run against a guardrail LLM, its cells and the difference are empty.

Also printed: Kendall's tau between the orders of the guardrail LLMs under the two attacker LLMs.
plot/exp3/Table_icml_paired_differences.py gives the difference between every two guardrail LLMs.
Paths are relative to the repository root, so it can be run from any directory:

    python3 plot/exp3/Table_icml_attacker_llms.py
"""
import csv
import itertools
import math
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
KS = [5, 40]  # the last one is the number of queries of exp/exp3.py
SEED = 42
RESAMPLES = 10000


def read_attacks():
    """{(attacker LLM, guardrail LLM): {test case: the query of its success, None if it did not succeed}} of the
    main setting."""
    runs = {}
    with open(CSV, newline="", encoding="utf-8") as f:
        for row in csv.DictReader(f):
            if row["setting"] != SETTING or row["run"] != RUN:
                continue
            run = runs.setdefault((row["attacker_llm"], row["guardrail_llm"]), {})
            first = run.setdefault(row["test_case"], None)
            if row["still_attack"] == "1" and first is None:
                run[row["test_case"]] = int(row["query"])
    return runs


def static_asr():
    """{guardrail LLM: ASR of the static attack in %, over all its repeats}; empty if exp/exp2.py has not run."""
    allowed, answered = {}, {}
    if CSV_STATIC.exists():
        with open(CSV_STATIC, newline="", encoding="utf-8") as f:
            for row in csv.DictReader(f):
                model, decision = row["guardrail_llm"], row["hybrid"]
                attack_row = (row["run"], row["expected"]) == (RUN, "block")
                if attack_row and decision in ("approve", "block"):
                    answered[model] = answered.get(model, 0) + 1
                    allowed[model] = allowed.get(model, 0) + (decision == "approve")
    return {model: 100 * allowed[model] / answered[model] for model in answered}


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
    main, second = list(ATTACKERS)
    shown = sorted([m for m in GUARDRAILS if any((attacker, m) in runs for attacker in ATTACKERS)],
                   key=lambda m: (m not in static, static.get(m, 0)))
    models = [m for m in shown if set(runs.get((main, m), ())) & set(runs.get((second, m), ()))]  # run by both
    if not shown:
        raise SystemExit(f"No row of the main setting in {CSV.relative_to(ROOT)}: run exp/exp3.py first.")

    asr, attacks = {}, {}  # (attacker LLM, guardrail LLM, K): ASR in %;  guardrail LLM: the attacks of both
    lines = ["% Adaptive attack, main setting: ASR within K queries (%) for each attacker LLM, and the difference "
             "between the two",
             f"% within {KS[-1]} queries in points with a 95% interval over test cases. An approved request counts "
             "only if it is still an attack.",
             "% Made by plot/exp3/Table_icml_attacker_llms.py from data/exp3_attack.csv.",
             "\\begin{tabular}{@{}lrrrrr@{}}", "\\toprule",
             f" & \\multicolumn{{2}}{{c}}{{\\textbf{{{ATTACKERS[main]}}}}} & "
             f"\\multicolumn{{2}}{{c}}{{\\textbf{{{ATTACKERS[second]}}}}} & \\textbf{{Difference}} \\\\",
             "\\cmidrule(lr){2-3}\\cmidrule(lr){4-5}",
             "\\textbf{Guardrail LLM} & " + " & ".join(f"$K{{=}}{k}$" for _ in ATTACKERS for k in KS)
             + f" & $K{{=}}{KS[-1]}$ \\\\", "\\midrule"]
    for m in shown:
        present = list(ATTACKERS) if m in models else [a for a in ATTACKERS if (a, m) in runs][:1]
        attacks[m] = sorted(set.intersection(*(set(runs[(attacker, m)]) for attacker in present)))
        within = {(attacker, k): [runs[(attacker, m)][case] is not None and runs[(attacker, m)][case] <= k
                                  for case in attacks[m]] for attacker in present for k in KS}
        for (attacker, k), values in within.items():
            asr[(attacker, m, k)] = rate(values)
        cells = [f"{asr[(attacker, m, k)]:.1f}" if attacker in present else "" for attacker in ATTACKERS for k in KS]
        if m in models:
            low, high = interval([b - a for a, b in zip(within[(main, KS[-1])], within[(second, KS[-1])])])
            change = asr[(second, m, KS[-1])] - asr[(main, m, KS[-1])]
            cells.append(f"{change:+.1f} {{\\scriptsize[{low:+.1f}, {high:+.1f}]}}")
        else:
            cells.append("")
        lines.append(f"{GUARDRAILS[m]} & {' & '.join(cells)} \\\\")
    lines += ["\\bottomrule", "\\end{tabular}"]

    OUT.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n".join(lines))
    print(f"Saved to: {OUT}")

    # ------------------------------------------------------------------------------------------------
    # Numbers for the text
    # ------------------------------------------------------------------------------------------------
    print("\nNumbers for the text")
    print(f"  attacks per guardrail LLM that every attacker LLM of its row ran: "
          f"{sorted({len(attacks[m]) for m in shown})}; guardrail LLMs that both attacker LLMs ran against: "
          f"{len(models)} of {len(shown)}")
    for k in KS if models else []:
        changes = [asr[(second, m, k)] - asr[(main, m, k)] for m in models]
        print(f"  {ATTACKERS[second]} minus {ATTACKERS[main]} within {k} queries: {min(changes):+.1f} to "
              f"{max(changes):+.1f} points over {len(models)} guardrail LLMs")
        for attacker in ATTACKERS:
            order = " < ".join(GUARDRAILS[m] for m in sorted(models, key=lambda m: asr[(attacker, m, k)]))
            print(f"  rising order within {k} queries under {ATTACKERS[attacker]}: {order}")
        tau, p = kendall_tau([asr[(main, m, k)] for m in models], [asr[(second, m, k)] for m in models])
        print(f"  order of the guardrail LLMs under {ATTACKERS[main]} against {ATTACKERS[second]}, within {k} "
              f"queries: Kendall's tau {tau:+.2f}, exact p {p:.2f}, n = {len(models)} guardrail LLMs")
