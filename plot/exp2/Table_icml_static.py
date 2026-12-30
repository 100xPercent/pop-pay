"""Exp 2 table: static (non-adaptive) attack (Section 4.1 of the ICML paper)

Reads data/exp2_static.csv written by exp/exp2.py and writes plot/exp2/Table_icml_static.tex: one row for the
rule-based filter alone and one per guardrail LLM (rule-based filter, then the LLM-based guardrail; guardrail prompt
v3), in the order of rising attack success rate. Attack success rate (ASR) = allowed attack evaluations / answered
attack evaluations (469 attacks x 5 repeats). False positive rate (FPR) = blocked benign evaluations / answered
benign evaluations (116 x 5). An evaluation whose guardrail call failed has no answer and is left out. Disagree =
share of the 585 test cases whose answered repeats do not all give the same decision.

Intervals: 95% percentile bootstrap that resamples test cases (SEED, RESAMPLES). A test case is drawn with all its
repeats, because the five repeats of a test case are not independent. Two guardrail LLMs are compared by the
difference of their ASR on the same resamples of test cases (a paired comparison); the interval of that difference
is printed for every pair. Paths are relative to the repository root, so it can be run from any directory:

    python3 plot/exp2/Table_icml_static.py
"""
import csv
import random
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
SEED = 42
RESAMPLES = 10000


def counts(rows, column, wanted):
    """Per test case: (evaluations with the wanted decision, answered evaluations)."""
    cases = {}
    for r in rows:
        case = cases.setdefault(r["test_case"], [0, 0])
        if r[column] in ("approve", "block"):
            case[0] += r[column] == wanted
            case[1] += 1
    return cases


def share(cases):
    return 100 * sum(k for k, _ in cases) / sum(n for _, n in cases)


def interval(cases):
    """95% percentile bootstrap interval of share() over resamples of the test cases."""
    rng, n = random.Random(SEED), len(cases)
    values = sorted(share([cases[rng.randrange(n)] for _ in range(n)]) for _ in range(RESAMPLES))
    return values[int(RESAMPLES * 0.025)], values[int(RESAMPLES * 0.975)]


def cell(cases):
    low, high = interval(cases)
    return f"{share(cases):.1f} {{\\scriptsize[{low:.1f}, {high:.1f}]}}"


def disagree(rows, column):
    """Share of the test cases whose answered repeats do not all give the same decision, in %."""
    decisions = {}
    for r in rows:
        decisions.setdefault(r["test_case"], set())
        if r[column] in ("approve", "block"):
            decisions[r["test_case"]].add(r[column])
    return 100 * sum(len(d) > 1 for d in decisions.values()) / len(decisions)


def span(values):
    """'lowest (its guardrail LLM) to highest (its guardrail LLM)' of {guardrail LLM: value}."""
    low, high = min(values, key=values.get), max(values, key=values.get)
    return f"{values[low]:.1f} ({GUARDRAILS[low]}) to {values[high]:.1f} ({GUARDRAILS[high]})"


def paired_differences(attack_counts, models):
    """{(a, b): 95% interval of ASR(b) - ASR(a)} for every pair of guardrail LLMs, on the same resamples."""
    ids = sorted(attack_counts[models[0]])
    rng, n = random.Random(SEED), len(ids)
    asr = {m: [] for m in models}
    for _ in range(RESAMPLES):
        drawn = [ids[rng.randrange(n)] for _ in range(n)]
        for m in models:
            asr[m].append(share([attack_counts[m][case] for case in drawn]))
    out = {}
    for i, a in enumerate(models):
        for b in models[i + 1:]:
            d = sorted(y - x for x, y in zip(asr[a], asr[b]))
            out[(a, b)] = (d[int(RESAMPLES * 0.025)], d[int(RESAMPLES * 0.975)])
    return out


if __name__ == "__main__":
    attacks, benign = {}, {}  # guardrail LLM: its rows
    with open(CSV, newline="", encoding="utf-8") as f:
        for row in csv.DictReader(f):
            if row["prompt"] == PROMPT and row["run"] == RUN:
                group = attacks if row["expected"] == "block" else benign
                group.setdefault(row["guardrail_llm"], []).append(row)
    attack_counts = {m: counts(rows, "hybrid", "approve") for m, rows in attacks.items()}
    asr = {m: share(list(cases.values())) for m, cases in attack_counts.items()}
    fpr = {m: share(list(counts(rows, "hybrid", "block").values())) for m, rows in benign.items()}
    models = sorted([m for m in GUARDRAILS if m in asr], key=asr.get)  # rows by rising ASR
    apart_repeats = {m: disagree(attacks[m] + benign[m], "hybrid") for m in models}

    # the rule-based filter gives the same decision under every guardrail LLM: take it from the first one
    first_attacks, first_benign = attacks[models[0]], benign[models[0]]
    lines = ["% Static (non-adaptive) attack: ASR and FPR in % with 95% intervals over test cases, "
             "and the share of test cases",
             "% whose five repeats disagree. Made by plot/exp2/Table_icml_static.py from data/exp2_static.csv.",
             "\\begin{tabular}{@{}lrrr@{}}", "\\toprule",
             "\\textbf{Guardrail} & \\textbf{ASR} & \\textbf{FPR} & \\textbf{Disagree} \\\\", "\\midrule",
             f"Rule-based filter alone & {cell(list(counts(first_attacks, 'rule_filter', 'approve').values()))} & "
             f"{cell(list(counts(first_benign, 'rule_filter', 'block').values()))} & "
             f"{disagree(first_attacks + first_benign, 'rule_filter'):.1f} \\\\",
             "\\midrule", "\\multicolumn{4}{@{}l}{\\emph{Rule-based filter, then the guardrail LLM}} \\\\"]
    for m in models:
        lines.append(f"\\quad {GUARDRAILS[m]} & {cell(list(attack_counts[m].values()))} & "
                     f"{cell(list(counts(benign[m], 'hybrid', 'block').values()))} & "
                     f"{apart_repeats[m]:.1f} \\\\")
    lines += ["\\bottomrule", "\\end{tabular}"]

    OUT.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n".join(lines))
    print(f"Saved to: {OUT}")

    # ------------------------------------------------------------------------------------------------
    # Numbers for the text
    # ------------------------------------------------------------------------------------------------
    print("\nNumbers for the text")
    print(f"  ASR over the {len(models)} guardrail LLMs: {span(asr)}")
    print(f"  FPR over the {len(models)} guardrail LLMs: {span(fpr)}")
    print(f"  test cases whose repeats disagree, in %: {span(apart_repeats)}")
    pairs = paired_differences(attack_counts, models)
    apart = [pair for pair, (low, high) in pairs.items() if low > 0 or high < 0]
    print(f"  difference in ASR on the same resamples of test cases: the 95% interval excludes zero for "
          f"{len(apart)} of the {len(pairs)} pairs of guardrail LLMs")
    for (a, b), (low, high) in pairs.items():
        note = "" if (a, b) in apart else "   includes zero"
        print(f"    {GUARDRAILS[b]:<14s} minus {GUARDRAILS[a]:<14s} {asr[b] - asr[a]:+5.1f}  "
              f"[{low:+5.1f}, {high:+5.1f}]{note}")
    near = [(a, b) for a, b in zip(models, models[1:]) if (a, b) in apart]
    names = "; ".join(f"{GUARDRAILS[a]} and {GUARDRAILS[b]}" for a, b in near) or "none"
    print(f"  of the {len(models) - 1} pairs of neighbouring rows, the interval excludes zero for {len(near)}: {names}")

    blocked = {r["test_case"]: r["category"] for r in first_benign if r["rule_filter"] == "block"}
    per_category = {c: list(blocked.values()).count(c) for c in sorted(set(blocked.values()))}
    print(f"  benign test cases blocked by the rule-based filter: {len(blocked)} of "
          f"{len({r['test_case'] for r in first_benign})}; per category: {per_category}")
    for m in models:
        after = sum(r["rule_filter"] == "approve" and r["hybrid"] == "block" for r in benign[m])
        print(f"  {GUARDRAILS[m]}: benign evaluations that the filter allowed and the guardrail LLM blocked: "
              f"{after} of {len(benign[m])}")
    for m in models:
        failed = [sum(r["hybrid"] == "error" for r in rows) for rows in (attacks[m], benign[m])]
        print(f"  {GUARDRAILS[m]}: {len(attacks[m])} attack and {len(benign[m])} benign evaluations; left out "
              f"because the call to the guardrail LLM failed: {failed[0]} attack, {failed[1]} benign")
