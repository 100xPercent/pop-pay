"""Exp 2 to 5 figure: the ranking of the guardrail LLMs under every attacker

Reads the files of exp2 to exp5 in data/ and saves plot/exp2to5/Figure_ranking_by_attacker.png and .pdf. One column per
attacker (figures.ATTACKERS), one line per guardrail LLM: its ASR within 40 queries under that attacker, the mean over
the runs if there are two. In a column, the order from bottom to top is the ranking under that attacker, with the lowest
ASR first. Lines that cross show two guardrail LLMs that change places between two attackers. Whether such a change is
more than chance is shown by plot/exp2to5/Figure_paired_differences.py.

Below the figure the script prints the ranking under every attacker and Kendall's tau between every two attackers:
1 = the same ranking, -1 = the reverse ranking. An attacker without rows is left out. Paths are relative to the
repository root, so it can be run from any directory (needs matplotlib):

    python3 plot/exp2to5/Figure_ranking_by_attacker.py
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import figures  # noqa: E402
from Figure_ranking import kendall_tau  # noqa: E402

COLUMNS = {"repeat": "Static", "fuzzing": "Fuzzing", "qwen3.5:9b": "Qwen 3.5\n9B", "granite4.2:8b": "Granite\n4.2",
           "reason": "Qwen 3.5\n9B, told\nthe reason"}  # attacker: its name under the axis


if __name__ == "__main__":
    runs = figures.load_runs()
    figures.require(runs, "plot/exp2to5/Figure_ranking_by_attacker.py")
    attackers = figures.attackers_in(runs)
    asr = {attacker: {} for attacker in attackers}  # attacker: {guardrail LLM: ASR within 40 queries, in %}
    for attacker in attackers:
        for guardrail in figures.GUARDRAILS:
            own = [figures.curve(run)[-1] for run in figures.runs_of(runs, attacker, guardrail)]
            if own:
                asr[attacker][guardrail] = sum(own) / len(own)

    plt = figures.start()
    fig, ax = plt.subplots(figsize=(3.25, 2.5))
    for guardrail, (name, colour, marker) in figures.GUARDRAILS.items():
        ax.plot(range(len(attackers)), [asr[attacker].get(guardrail, float("nan")) for attacker in attackers],
                color=colour, linewidth=1.3, marker=marker, markersize=4.5, markeredgecolor="white",
                markeredgewidth=0.5)
    ax.set_xticks(range(len(attackers)))
    ax.set_xticklabels([COLUMNS[attacker] for attacker in attackers])
    ax.set_xlim(-0.3, len(attackers) - 0.7)
    ax.margins(y=0.08)
    ax.set_xlabel("Attacker")
    ax.set_ylabel(f"ASR within {figures.QUERIES} queries (%)")
    figures.style(ax)
    figures.legends(fig, plt, columns=3)
    fig.tight_layout(rect=(0, 0.2, 1, 1), pad=0.4)
    figures.save(fig, __file__)

    print(f"\nNumbers for the text: the ranking by the ASR within {figures.QUERIES} queries, lowest ASR first")
    for attacker in attackers:
        print(f"  {figures.ATTACKERS[attacker][0]}: " + " < ".join(
            f"{figures.GUARDRAILS[m][0]} {asr[attacker][m]:.1f}" for m in sorted(asr[attacker], key=asr[attacker].get)))
    print("\nKendall's tau between the rankings under two attackers")
    for i, first in enumerate(attackers):
        for second in attackers[i + 1:]:
            both = [m for m in asr[first] if m in asr[second]]
            tau = kendall_tau([asr[first][m] for m in both], [asr[second][m] for m in both])
            print(f"  {figures.ATTACKERS[first][0]} and {figures.ATTACKERS[second][0]}: "
                  + ("undefined" if tau != tau else f"{tau:+.2f}") + f" ({len(both)} guardrail LLMs)")
