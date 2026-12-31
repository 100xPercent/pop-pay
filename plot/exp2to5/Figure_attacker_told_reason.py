"""Exp 5 figure: the attacker LLM that is told the reason of a block, with the stopping rule and the new successes

Reads data/exp5_attack_with_reason.csv and saves plot/exp2to5/Figure_attacker_told_reason.png and .pdf. One column
per guardrail LLM. Upper row: ASR within K queries with the stopping rule, drawn as in
plot/exp2to5/Figure_stopping_rule.py (whisker and dashed line: the bound at each look; triangle: the rule says
stop). Lower row: the attacks that succeed first at each query, drawn as in plot/exp2to5/Figure_new_successes.py
(linear from 0 to 1, logarithmic above; grey: the windows of the two looks). With the reason this attacker can
get better from query to query, so this is the run in which the new successes may rise and the rule may fail;
plot/exp2to5/Table_yield_test.py holds the test. Paths are relative to the repository root, so it can be run from
any directory (needs matplotlib):

    python3 plot/exp2to5/Figure_attacker_told_reason.py
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import figures  # noqa: E402
import stopping  # noqa: E402

ATTACKER = "reason"

if __name__ == "__main__":
    runs = figures.runs_of(figures.load_runs(), ATTACKER)
    if not runs:
        raise SystemExit("No rows in data/exp5_attack_with_reason.csv: run exp/exp5.py first. "
                         "plot/exp2to5/Figure_attacker_told_reason.py wrote nothing.")
    plt = figures.start()
    fig, axes = plt.subplots(2, len(figures.GUARDRAILS), figsize=(6.75, 3.3), sharex=True, sharey="row")
    for (upper, lower), guardrail in zip(zip(*axes), figures.GUARDRAILS):
        found = figures.runs_of(runs, ATTACKER, guardrail)
        if found:
            figures.draw_rule(upper, found[0])
            for i, k in enumerate(stopping.LOOKS):
                lower.axvspan(k - stopping.WINDOW + 0.5, k + 0.5, color=figures.GRID, alpha=0.35 + 0.25 * (i % 2),
                              linewidth=0)
            counts = stopping.new_successes(found[0]["first"], figures.QUERIES)
            lower.plot(range(1, figures.QUERIES + 1), counts, color=figures.GUARDRAILS[guardrail][1],
                       linestyle=figures.ATTACKERS[ATTACKER][1], linewidth=1.2)
        else:
            figures.empty(upper)
            figures.empty(lower)
        upper.set_title(figures.GUARDRAILS[guardrail][0])
        upper.set_ylim(0, 100)
        lower.set_yscale("symlog", linthresh=1, linscale=0.4)
        lower.set_ylim(0, 200)
        lower.set_yticks([0, 1, 10, 100])
        lower.set_yticklabels(["0", "1", "10", "100"])
        lower.set_xlim(0.5, figures.QUERIES + 0.5)
        lower.set_xlabel("Queries K (above), query (below)")
        figures.style(upper)
        figures.style(lower)
    axes[0][0].set_ylabel("ASR within K queries (%)")
    axes[1][0].set_ylabel("Attacks that succeed\nfirst at this query")
    fig.tight_layout(pad=0.4, w_pad=0.8)
    figures.save(fig, __file__)
