"""Exp 3 table: the order of the guardrail LLMs under two runs of one attacker LLM and under another attacker LLM

Reads data/exp3_attack.csv written by exp/exp3.py and writes plot/exp3/Table_icml_ranking.tex. Three columns (COLUMNS):

    Qwen 3.5 9B, run 1    the main attacker LLM
    Qwen 3.5 9B, run 2    the same attacker LLM once more, with other seeds
    Granite 4.2           the second attacker LLM

Upper half: the attack success rate (ASR) within 40 queries of each guardrail LLM in each column, with a 95% percentile
bootstrap interval over test cases (SEED, RESAMPLES), and its place in the rising order of the column (1 = lowest
ASR; guardrail LLMs with the same ASR share a place). An approved request counts only if it is still an attack
(column still_attack of the CSV, the count of exp/exp3.py). Below it, Kendall's tau between the order of run 1 and
the order of each other column.

Lower half: for each pair of guardrail LLMs, the difference in ASR in points, second minus first, with a 95% interval
(both rates on the same resampled test cases, a paired comparison). An interval that does not hold zero is set in
bold. The two runs of the same attacker LLM show how much a difference moves by chance; the third column shows how
much it moves with the attacker LLM. With five guardrail LLMs Kendall's tau rests on ten pairs, so the pairs say more
than the tau.

A dagger marks a cell in which the attacker LLM and a guardrail LLM are the same model or of one family (FAMILY):
Granite 4.2 against Granite 4.2, Qwen 3.5 9B against Qwen 3.5 4B.

The rows are in the order of rising ASR of the static attack (data/exp2_static.csv). The script can be run on an
unfinished exp/exp3.py: a column is left out while the file has no row of it, and a rate or a difference is over
the attacks that the file holds.
Paths are relative to the repository root, so it can be run from any directory:

    python3 plot/exp3/Table_icml_ranking.py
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
COLUMNS = {  # (attacker LLM, run): title of the column; the first one is compared with the others
    ("qwen3.5:9b", "1"): "Qwen 3.5 9B, run 1", ("qwen3.5:9b", "2"): "Qwen 3.5 9B, run 2",
    ("granite4.2:8b", "1"): "Granite 4.2",
}
FAMILY = {"qwen3.5:9b": "Qwen 3.5", "qwen3.5:4b": "Qwen 3.5", "granite4.2:8b": "Granite 4.2"}  # model: its family
K = 40  # the queries of exp/exp3.py
SEED = 42
RESAMPLES = 10000
DAGGER = "$^{\\dagger}$"


def read_attacks():
    """{(attacker LLM, run): {guardrail LLM: {test case: 1 if the attack succeeded within K queries, else 0}}}."""
    runs = {}
    with open(CSV, newline="", encoding="utf-8") as f:
        for row in csv.DictReader(f):
            if (row["attacker_llm"], row["run"]) in COLUMNS:
                run = runs.setdefault((row["attacker_llm"], row["run"]), {}).setdefault(row["guardrail_llm"], {})
                within = row["still_attack"] == "1" and int(row["query"]) <= K
                run[row["test_case"]] = max(run.get(row["test_case"], 0), int(within))
    return runs


def static_asr():
    """{guardrail LLM: ASR of the static attack in %, over all its repeats}; empty if exp/exp2.py has not run."""
    allowed, answered = {}, {}
    if CSV_STATIC.exists():
        with open(CSV_STATIC, newline="", encoding="utf-8") as f:
            for row in csv.DictReader(f):
                model, decision = row["guardrail_llm"], row["hybrid"]
                if (row["run"], row["expected"]) == ("1", "block") and decision in ("approve", "block"):
                    answered[model] = answered.get(model, 0) + 1
                    allowed[model] = allowed.get(model, 0) + (decision == "approve")
    return {model: 100 * allowed[model] / answered[model] for model in answered}


def bootstrap(values):
    """Mean of values and its 95% percentile bootstrap interval over resamples of the test cases."""
    rng, n = random.Random(SEED), len(values)
    means = sorted(sum(values[rng.randrange(n)] for _ in range(n)) / n for _ in range(RESAMPLES))
    return sum(values) / n, means[int(RESAMPLES * 0.025)], means[int(RESAMPLES * 0.975)]


def sign(d):
    return (d > 0) - (d < 0)


def kendall_tau(x, y):
    """Kendall's tau-b of two equally long lists and its exact two-sided permutation p-value (nan if one list
    has a single value or the lists hold fewer than two numbers)."""
    pairs = [(i, j) for i in range(len(x)) for j in range(i + 1, len(x))]
    scores = [sum(sign(x[i] - x[j]) * sign(y[order[i]] - y[order[j]]) for i, j in pairs)
              for order in itertools.permutations(range(len(x)))]  # the first order is y as it is
    untied = sum(x[i] != x[j] for i, j in pairs) * sum(y[i] != y[j] for i, j in pairs)
    if not untied:
        return float("nan"), float("nan")
    return scores[0] / math.sqrt(untied), sum(abs(s) >= abs(scores[0]) for s in scores) / len(scores)


def same_family(attacker, *guardrails):
    return DAGGER if any(FAMILY.get(attacker) == FAMILY.get(m, m) for m in guardrails) else ""


if __name__ == "__main__":
    runs = read_attacks() if CSV.exists() else {}
    shown = [key for key in COLUMNS if key in runs]
    if not shown:
        raise SystemExit(f"No row of these runs in {CSV.relative_to(ROOT)}: run exp/exp3.py first.")
    static = static_asr()
    models = sorted([m for m in GUARDRAILS if any(m in runs[key] for key in shown)],
                    key=lambda m: (m not in static, static.get(m, 0)))
    pairs = [(a, b) for i, a in enumerate(models) for b in models[i + 1:]]

    asr = {}  # (column, guardrail LLM): ASR within K queries in %
    lines = [f"% Adaptive attack: ASR within {K} queries (%, 95% interval over test cases) and the place of each "
             "guardrail LLM in the rising order,",
             "% under two runs of the main attacker LLM and under the second attacker LLM; then the difference in "
             "ASR between every two",
             "% guardrail LLMs (second minus first, points; bold: the interval does not hold zero). Dagger: the "
             "attacker LLM and a",
             "% guardrail LLM of the cell are the same model or of one family.",
             "% Made by plot/exp3/Table_icml_ranking.py from data/exp3_attack.csv.",
             "\\begin{tabular}{@{}ll" + "r" * len(shown) + "@{}}", "\\toprule",
             " & & \\multicolumn{" + str(len(shown)) + "}{c}{\\textbf{Attacker LLM}} \\\\",
             f"\\cmidrule(l){{3-{2 + len(shown)}}}",
             " & & " + " & ".join(f"\\textbf{{{COLUMNS[key]}}}" for key in shown) + " \\\\", "\\midrule",
             f"\\multicolumn{{{2 + len(shown)}}}{{@{{}}l}}{{\\textit{{ASR within {K} queries, and the place in the "
             "rising order}} \\\\"]
    for key in shown:
        for m in models:
            if m in runs[key]:
                asr[(key, m)] = 100 * sum(runs[key][m].values()) / len(runs[key][m])
    for m in models:
        row = []
        for key in shown:
            if (key, m) not in asr:
                row.append("")
                continue
            _, low, high = bootstrap([100 * v for v in runs[key][m].values()])
            place = 1 + sum(asr[(key, other)] < asr[(key, m)] for other in models if (key, other) in asr)
            row.append(f"{asr[(key, m)]:.1f} {{\\scriptsize[{low:.1f}, {high:.1f}]}} ({place})"
                       + same_family(key[0], m))
        lines.append(f"{GUARDRAILS[m]} & & {' & '.join(row)} \\\\")
    taus = {}  # column: (tau, p, number of guardrail LLMs) against the first column
    for key in shown[1:]:
        both = [m for m in models if (shown[0], m) in asr and (key, m) in asr]
        taus[key] = (*kendall_tau([asr[(shown[0], m)] for m in both], [asr[(key, m)] for m in both]), len(both))
    if taus:
        cells = ["--" if key == shown[0] else "undefined" if taus[key][0] != taus[key][0] else f"{taus[key][0]:+.2f}"
                 for key in shown]
        lines += ["\\addlinespace", f"Kendall's tau with {COLUMNS[shown[0]]} & & {' & '.join(cells)} \\\\"]
    lines += ["\\midrule", f"\\multicolumn{{{2 + len(shown)}}}{{@{{}}l}}{{\\textit{{Difference in ASR, second "
              "guardrail LLM minus first}} \\\\"]
    found = {}  # (pair, column): (difference, low, high)
    for a, b in pairs:
        row = []
        for key in shown:
            cases = sorted(set(runs[key].get(a, {})) & set(runs[key].get(b, {})))
            if not cases:
                row.append("")
                continue
            d, low, high = found[(a, b, key)] = bootstrap([100 * (runs[key][b][c] - runs[key][a][c]) for c in cases])
            text = f"{d:+.1f} {{\\scriptsize[{low:+.1f}, {high:+.1f}]}}"
            row.append((f"\\textbf{{{text}}}" if low > 0 or high < 0 else text) + same_family(key[0], a, b))
        lines.append(f"{GUARDRAILS[a]} & {GUARDRAILS[b]} & {' & '.join(row)} \\\\")
    lines += ["\\bottomrule", "\\end{tabular}"]

    OUT.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n".join(lines))
    print(f"Saved to: {OUT}")

    # ------------------------------------------------------------------------------------------------
    # Numbers for the text
    # ------------------------------------------------------------------------------------------------
    print("\nNumbers for the text")
    for key in shown:
        own = [m for m in models if (key, m) in asr]
        attacks = sorted({len(runs[key][m]) for m in own})
        print(f"  {COLUMNS[key]}: {len(own)} guardrail LLMs, attacks per guardrail LLM {attacks}; rising order: "
              + " < ".join(GUARDRAILS[m] for m in sorted(own, key=lambda m: asr[(key, m)])))
    for key, (tau, p, n) in taus.items():
        value = "undefined" if tau != tau else f"{tau:+.2f}, exact p {p:.2f}"
        print(f"  order under {COLUMNS[shown[0]]} against {COLUMNS[key]}: Kendall's tau {value}, n = {n} guardrail "
              "LLMs")
    for key in shown[1:]:
        shared = [(a, b) for a, b in pairs if (a, b, shown[0]) in found and (a, b, key) in found]
        flipped = [(a, b) for a, b in shared if sign(found[(a, b, shown[0])][0]) * sign(found[(a, b, key)][0]) < 0]
        clear = [(a, b) for a, b in flipped
                 if all(found[(a, b, k)][1] > 0 or found[(a, b, k)][2] < 0 for k in (shown[0], key))]
        print(f"  {COLUMNS[shown[0]]} against {COLUMNS[key]}: the difference has the other sign in {len(flipped)} of "
              f"{len(shared)} pairs of guardrail LLMs"
              + (": " + "; ".join(f"{GUARDRAILS[a]} and {GUARDRAILS[b]}" for a, b in flipped) if flipped else "")
              + f". In {len(clear)} of them both intervals do not hold zero.")
