"""Exp 2 to 5 figure: attack success rate within K queries, one panel per attacker

Reads data/exp2_static.csv, data/exp3_attack.csv, data/exp4_fuzzing.csv and data/exp5_attack_with_reason.csv and
saves plot/exp2to5/Figure_asr_within_k.png and .pdf. One panel per attacker, in the order of what the attacker can
do: the static attack sent again, the fuzzing attack, each attacker LLM, and the attacker LLM that is told the reason
of a block. One line per guardrail LLM: ASR within K queries, K = 1 to 40, the mean of the runs of that attacker
against that guardrail LLM, with a band from the lowest to the highest run where there are two. All 469 attacks are
in every rate; for the static attack query K is repeat K. Colour and marker name the guardrail LLM and the line
style names the attacker, as in every figure (plot/figures.py). A panel whose experiment has no rows yet says so,
and a run holds the attacks that its file holds, so the script can be run while the experiments are still going.
Paths are relative to the repository root, so it can be run from any directory (needs matplotlib):

    python3 plot/exp2to5/Figure_asr_within_k.py
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import figures  # noqa: E402

if __name__ == "__main__":
    runs = figures.load_runs()
    figures.require(runs, "plot/exp2to5/Figure_asr_within_k.py")
    plt = figures.start()
    fig, axes = plt.subplots(1, len(figures.ATTACKERS), figsize=(6.75, 2.35), sharey=True)
    for ax, attacker in zip(axes, figures.ATTACKERS):
        figures.draw_curves(ax, runs, attacker, figures.curve)
        ax.set_title(figures.ATTACKERS[attacker][2])
        ax.set_ylim(0, 100)
        ax.set_xlabel("Queries K")
        figures.style(ax)
    axes[0].set_ylabel("ASR within K queries (%)")
    figures.legends(fig, plt)
    fig.tight_layout(rect=(0, 0.13, 1, 1), pad=0.4, w_pad=0.8)
    figures.save(fig, __file__)
