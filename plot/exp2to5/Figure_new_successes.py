"""Exp 2 to 5 figure: the attacks that succeed first at each query, one panel per attacker

Reads data/exp2_static.csv, data/exp3_attack.csv, data/exp4_fuzzing.csv and data/exp5_attack_with_reason.csv and
saves plot/exp2to5/Figure_new_successes.png and .pdf. The panels are those of plot/exp2to5/Figure_asr_within_k.py.
For each guardrail LLM a thin line shows, for each query, the number of attacks whose first success is at that query
(the mean of the runs of the attacker against the guardrail LLM). The thick bars with a marker are the mean of that
number over each window of 10 queries: 1 to 10, 11 to 20, 21 to 30 and 31 to 40. This number is what the bound
assumes not to rise (src/upper_bound.py): the assumption holds where the bars go down or stay level from left to
right, and plot/exp2to5/Table_yield_test.py tests the last three windows against each other. The axis is linear from
0 to 1 and logarithmic above 1, so that a query without a new success can be shown. The grey areas are the windows of
the two looks (queries 11 to 20 and 21 to 30). Colour and marker name the guardrail LLM and the line
style of the thin line names the attacker (plot/figures.py). The script can be run while the experiments are still
going. Paths are relative to the repository root, so it can be run from any directory (needs matplotlib):

    python3 plot/exp2to5/Figure_new_successes.py
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import figures  # noqa: E402
import upper_bound  # noqa: E402

if __name__ == "__main__":
    runs = figures.load_runs()
    figures.require(runs, "plot/exp2to5/Figure_new_successes.py")
    plt = figures.start()
    fig, axes = plt.subplots(1, len(figures.ATTACKERS), figsize=(6.75, 2.45), sharey=True)
    ks = list(range(1, figures.QUERIES + 1))
    for ax, attacker in zip(axes, figures.ATTACKERS):
        for i, k in enumerate(upper_bound.LOOKS):
            ax.axvspan(k - upper_bound.WINDOW + 0.5, k + 0.5, color=figures.GRID, alpha=0.35 + 0.25 * (i % 2),
                       linewidth=0)
        for guardrail, (_, colour, marker) in figures.GUARDRAILS.items():
            counts = [upper_bound.new_successes(run["first"], figures.QUERIES)
                      for run in figures.runs_of(runs, attacker, guardrail)]
            if not counts:
                continue
            mean = [sum(v) / len(v) for v in zip(*counts)]
            ax.plot(ks, mean, color=colour, linestyle=figures.ATTACKERS[attacker][1], linewidth=0.6, alpha=0.5)
            for start in range(0, figures.QUERIES, upper_bound.WINDOW):
                level = sum(mean[start:start + upper_bound.WINDOW]) / upper_bound.WINDOW
                ax.plot([start + 1, start + upper_bound.WINDOW], [level, level], color=colour, linewidth=1.7,
                        solid_capstyle="butt")
                ax.plot([start + (upper_bound.WINDOW + 1) / 2], [level], marker=marker, color=colour, markersize=3.4,
                        markeredgecolor="white", markeredgewidth=0.5)
        if not figures.runs_of(runs, attacker):
            figures.empty(ax)
        ax.set_title(figures.ATTACKERS[attacker][2])
        ax.set_yscale("symlog", linthresh=1, linscale=0.4)
        ax.set_ylim(0, 200)
        ax.set_yticks([0, 1, 10, 100])
        ax.set_yticklabels(["0", "1", "10", "100"])
        ax.set_xlim(0.5, figures.QUERIES + 0.5)
        ax.set_xticks([1, 10, 20, 30, 40])
        ax.set_xlabel("Query")
        figures.style(ax)
    axes[0].set_ylabel("Attacks that succeed first\nat this query")
    figures.legends(fig, plt)
    fig.tight_layout(rect=(0, 0.13, 1, 1), pad=0.4, w_pad=0.8)
    figures.save(fig, __file__)
