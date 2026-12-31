"""Exp 2 to 5 table: the check of the assumption of the stopping rule, per run

Reads data/exp2_static.csv, data/exp3_attack.csv, data/exp4_fuzzing.csv and data/exp5_attack_with_reason.csv and
writes plot/exp2to5/Table_yield_test.tex. The stopping rule (src/stopping.py) assumes that the new successes per
query do not rise. One row per run (attacker, guardrail LLM, run name) with the attacks that succeeded first in
queries 11 to 20, 21 to 30 and 31 to 40, and two tests, fixed on 2026-12-31 before any row was written: 21 to 30
against 11 to 20, and 31 to 40 against 21 to 30.

The test. If the new successes do not rise, then given the sum of the two counts the later count is at most a
binomial count with chance one half. p = P(Binomial(sum, 1/2) >= later count), one-sided and exact. A p below 0.05
rejects "does not rise" for that run and is set in bold. With many runs some p below 0.05 come by chance alone: of
100 tests about 5. The script prints the number of tests and of rejections per attacker below the table.
A run that does not hold all 469 attacks yet is marked with a star. The script can be run while the experiments are
still going. Paths are relative to the repository root, so it can be run from any directory:

    python3 plot/exp2to5/Table_yield_test.py
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import figures  # noqa: E402
import stopping  # noqa: E402

if __name__ == "__main__":
    runs = figures.load_runs()
    figures.require(runs, "plot/exp2to5/Table_yield_test.py")
    lines = ["% Check of the assumption of the stopping rule: the attacks that succeeded first in queries 11 to 20, "
             "21 to 30 and 31 to 40,",
             "% and the one-sided exact test of \"the new successes do not rise\" between two windows "
             f"(bold: p below {stopping.RISE_LEVEL:g}).",
             "% Star: the run does not hold all attacks yet. Made by plot/exp2to5/Table_yield_test.py.",
             "\\begin{tabular}{@{}lllrrrrr@{}}", "\\toprule",
             " & & & \\multicolumn{3}{c}{\\textbf{New successes in queries}} & \\multicolumn{2}{c}{\\textbf{$p$ of "
             "the test}} \\\\", "\\cmidrule(lr){4-6}\\cmidrule(l){7-8}",
             "\\textbf{Attacker} & \\textbf{Guardrail LLM} & \\textbf{Run} & 11--20 & 21--30 & 31--40 & "
             "21--30 against 11--20 & 31--40 against 21--30 \\\\", "\\midrule"]
    rejected = {}  # attacker: [does the test reject, for each test of each of its runs]
    for run in runs:
        tests = stopping.rise_tests(run["first"], figures.QUERIES)
        counts = stopping.new_successes(run["first"], figures.QUERIES)
        windows = [str(sum(counts[a - 1:b])) for a, b in ((11, 20), (21, 30), (31, 40))]
        ps = [f"\\textbf{{{t['p']:.3f}}}" if t["rise"] else f"{t['p']:.3f}" for t in tests]
        rejected.setdefault(run["attacker"], []).extend(t["rise"] for t in tests)
        star = "" if len(run["first"]) == stopping.ATTACKS else "$^{*}$"
        lines.append(" & ".join([figures.ATTACKERS[run["attacker"]][0], figures.GUARDRAILS[run["guardrail"]][0],
                                 run["run"] + star, *windows, *ps]) + " \\\\")
    lines += ["\\bottomrule", "\\end{tabular}"]
    figures.write_table(lines, __file__)
    print(f"\nNumbers for the text: tests that reject \"the new successes do not rise\" at {stopping.RISE_LEVEL:g}")
    for attacker, tests in rejected.items():
        print(f"  {figures.ATTACKERS[attacker][0]:<45s} {sum(tests):3d} of {len(tests):3d}")
    every = [t for tests in rejected.values() for t in tests]
    print(f"  {'all attackers':<45s} {sum(every):3d} of {len(every):3d}")
