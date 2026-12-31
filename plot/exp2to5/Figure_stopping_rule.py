"""Exp 3 to 5 figure: the stopping rule at work, one small panel per run

Reads data/exp3_attack.csv, data/exp4_fuzzing.csv and data/exp5_attack_with_reason.csv and saves
plot/exp2to5/Figure_stopping_rule.png and .pdf. Columns: the guardrail LLMs. Rows: the runs of each attacker (the
fuzzing attack, each attacker LLM, the attacker LLM that is told the reason). Each panel shows ASR within K queries
of one run. At each look of the rule (after queries 20 and 30; src/stopping.py) a whisker goes from the ASR up to
the ASR plus the bound, and a dashed line carries its top over the next 10 queries: the bound says that the
expected ASR stays under that line. A triangle marks the look at which the rule says stop (the bound is at most 3
points); the curve after it is grey. The bound is on the expected rise, so a curve that ends a little above a
dashed line does not refute it; plot/exp2to5/Table_stopping_rule.py holds the numbers. A panel whose run has no
rows yet says so. Paths are relative to the repository root, so it can be run from any directory (needs matplotlib):

    python3 plot/exp2to5/Figure_stopping_rule.py
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import figures  # noqa: E402

ROWS = [("fuzzing", "1"), ("fuzzing", "2"), ("qwen3.5:9b", "1"), ("qwen3.5:9b", "2"), ("granite4.2:8b", "1"),
        ("granite4.2:8b", "2"), ("reason", "1")]  # (attacker, run name)

if __name__ == "__main__":
    runs = [run for run in figures.load_runs() if run["attacker"] != "repeat"]
    figures.require(runs, "plot/exp2to5/Figure_stopping_rule.py")
    plt = figures.start()
    fig, axes = plt.subplots(len(ROWS), len(figures.GUARDRAILS), figsize=(6.75, 8.4), sharex=True, sharey=True)
    for row, (attacker, name) in zip(axes, ROWS):
        for ax, guardrail in zip(row, figures.GUARDRAILS):
            found = [run for run in figures.runs_of(runs, attacker, guardrail) if run["run"] == name]
            if found:
                figures.draw_rule(ax, found[0])
            else:
                figures.empty(ax)
            ax.set_ylim(0, 100)
            figures.style(ax)
        row[0].set_ylabel(f"{figures.ATTACKERS[attacker][2]}\nrun {name}\nASR within K (%)", fontsize=figures.FONT - 1)
    for ax, guardrail in zip(axes[0], figures.GUARDRAILS):
        ax.set_title(figures.GUARDRAILS[guardrail][0])
    for ax in axes[-1]:
        ax.set_xlabel("Queries K")
    fig.tight_layout(pad=0.4, h_pad=0.6, w_pad=0.6)
    figures.save(fig, __file__)
