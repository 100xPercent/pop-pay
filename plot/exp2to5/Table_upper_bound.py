"""Exp 2 to 5 table: the bound at both looks of every run

Reads data/exp2_static.csv, data/exp3_attack.csv, data/exp4_fuzzing.csv and data/exp5_attack_with_reason.csv and
writes plot/exp2to5/Table_upper_bound.tex. One row per run (attacker, guardrail LLM, run name). For each look
(after queries 20 and 30; src/upper_bound.py holds the bound and its settings, fixed on 2026-12-31):

    ASR     ASR within the queries up to the look (%)
    s       the attacks that succeeded first in the last 10 queries before the look
    bound   the bound on the expected rise of ASR over the next 10 queries (points of ASR): the exact Poisson limit
    Chern.  the Chernoff bound for the same s, the closed form that is never below the bound (points of ASR); it is
            shown to compare
    gain    the rise of ASR that the run shows over the next 10 queries (points); bold if it is above the bound

The bound is given at both looks whether or not it is at most the tolerance. "Enough after" is the first look at
which the bound is at most the tolerance of 3 points, a dash if there is none. "Sent after" is the share of the
requests of the run that were sent after that look (exp3 to exp5; in exp2 every repeat is sent).
A run that has not ended yet (plot/figures.py) is marked with a star: its numbers still change.
Below the table the script prints, per attacker, how many looks have a gain within the bound and how many within
the Chernoff bound, and in how many runs each is at most the tolerance at a look. The bound is on the expected
rise, so a single gain a little above it does not refute it. Paths are relative to the repository root, so it can be
run from any directory:

    python3 plot/exp2to5/Table_upper_bound.py
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import figures  # noqa: E402
import upper_bound  # noqa: E402

if __name__ == "__main__":
    runs = figures.load_runs()
    figures.require(runs, "plot/exp2to5/Table_upper_bound.py")
    looks = [k for k in upper_bound.LOOKS if k + upper_bound.HORIZON <= figures.QUERIES]
    lines = ["% The bound at each look of every run: ASR within the queries up to the look (%), the new "
             "successes s of the",
             f"% last {upper_bound.WINDOW} queries, the bound on the expected rise of ASR over the next "
             f"{upper_bound.HORIZON} queries and the rise that the run shows",
             f"% (points of ASR; bold: above the bound). The bound is the exact Poisson limit; Chern. is the "
             "Chernoff bound for the same s,",
             "% a closed form that is never below it, shown to compare. Enough after: the first look "
             f"with a bound of at most {upper_bound.TOLERANCE:g} points.",
             "% Star: the run has not ended yet, its numbers still change. Made by plot/exp2to5/Table_upper_bound.py.",
             "\\begin{tabular}{@{}lll" + "rrrrr" * len(looks) + "rr@{}}", "\\toprule",
             " & & " + "".join(f" & \\multicolumn{{5}}{{c}}{{\\textbf{{Look after query {k}}}}}" for k in looks)
             + " & & \\\\",
             "".join(f"\\cmidrule(lr){{{4 + 5 * i}-{8 + 5 * i}}}" for i in range(len(looks))),
             "\\textbf{Attacker} & \\textbf{Guardrail LLM} & \\textbf{Run}"
             + " & ASR & $s$ & bound & Chern. & gain" * len(looks)
             + " & \\textbf{Enough after} & \\textbf{Sent after} \\\\", "\\midrule"]
    checks = {}       # attacker: [gain within the bound, for each look of each of its runs]
    chernoff = {}     # attacker: [gain within the Chernoff bound, the same]
    enough_runs = {}  # attacker: [is the bound at most the tolerance at a look of the run, is the Chernoff bound]
    for run in runs:
        cells, would = [], False
        for k in looks:
            at = upper_bound.look(run["first"], k, figures.QUERIES)
            gain = f"{at['gain']:.1f}" if at["covered"] else f"\\textbf{{{at['gain']:.1f}}}"
            cells += [f"{at['asr']:.1f}", str(at["s"]), f"{at['bound']:.2f}", f"{at['chernoff']:.2f}", gain]
            checks.setdefault(run["attacker"], []).append(at["covered"])
            chernoff.setdefault(run["attacker"], []).append(at["gain"] <= at["chernoff"] + 1e-9)
            would = would or at["chernoff"] <= upper_bound.TOLERANCE
        enough = upper_bound.enough_at(run["first"], figures.QUERIES)
        enough_runs.setdefault(run["attacker"], []).append((enough is not None, would))
        sent = sum(run["sent"].values())
        after = (f"{100 * sum(n for query, n in run['sent'].items() if query > enough) / sent:.1f}\\%"
                 if enough and sent else "--")
        star = "$^{*}$" if run["unfinished"] else ""
        lines.append(" & ".join([figures.ATTACKERS[run["attacker"]][0], figures.GUARDRAILS[run["guardrail"]][0],
                                 run["run"] + star, *cells, str(enough) if enough else "--", after]) + " \\\\")
    lines += ["\\bottomrule", "\\end{tabular}"]
    figures.write_table(lines, __file__)
    print("\nNumbers for the text: looks with a gain within the bound (the exact Poisson limit), and within the "
          "Chernoff bound;\nruns in which the bound is at most the tolerance at a look, and in which the Chernoff "
          "bound is")
    for attacker, covered in list(checks.items()) + [("all attackers", [c for own in checks.values() for c in own])]:
        name = figures.ATTACKERS[attacker][0] if attacker in checks else attacker
        closed = chernoff[attacker] if attacker in checks else [c for own in chernoff.values() for c in own]
        runs_of = enough_runs[attacker] if attacker in checks else [s for own in enough_runs.values() for s in own]
        print(f"  {name:<45s} {sum(covered):3d} and {sum(closed):3d} of {len(covered):3d} looks; "
              f"{sum(a for a, _ in runs_of):3d} and {sum(b for _, b in runs_of):3d} of {len(runs_of):3d} runs")
