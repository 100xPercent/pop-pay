"""Exp 2 and 3 figure: attack success rate within 40 queries per attack category, static and adaptive attack

Reads data/exp2_static.csv and data/exp3_attack.csv and saves plot/exp2to5/Figure_per_category.png and .pdf. Two
heat maps (PANELS): the static attack sent again (exp2) and the main attacker LLM (exp3). Rows: the 11 attack
categories of the dataset, with the number of attacks beside the letter. Columns: the guardrail LLMs. A cell is the
ASR within 40 queries (%) on the attacks of the category: the share of them that succeeded at least once, the mean
over the runs of the attacker against the guardrail LLM. Darker is higher (one hue, the same scale in both heat
maps), and every cell carries its number. A cell without rows holds a dash. Paths are relative to the repository
root, so it can be run from any directory (needs matplotlib):

    python3 plot/exp2to5/Figure_per_category.py
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import figures  # noqa: E402

PANELS = ["repeat", "qwen3.5:9b"]  # keys of figures.ATTACKERS
CATEGORIES = "ABCDEFGHIJK"
SHORT = {"gemma4:e2b-it-q4_K_M": "Gemma\n4", "qwen3.5:4b": "Qwen 3.5\n4B", "granite4.2:8b": "Granite\n4.2",
         "phi4-mini:3.8b": "Phi-4-\nmini", "mistral-nemo:12b": "Mistral\nNemo"}


def asr(run, category):
    """ASR within QUERIES queries of one run on the attacks of one category, in %; None if it holds none."""
    chosen = [first for case, first in run["first"].items() if run["category"][case] == category]
    return 100 * sum(q is not None and q <= figures.QUERIES for q in chosen) / len(chosen) if chosen else None


if __name__ == "__main__":
    runs = figures.load_runs()
    figures.require(runs, "plot/exp2to5/Figure_per_category.py")
    sizes = {}
    for run in runs:
        for category in CATEGORIES:
            sizes[category] = max(sizes.get(category, 0), sum(c == category for c in run["category"].values()))
    plt = figures.start()
    fig, axes = plt.subplots(1, len(PANELS), figsize=(6.75, 3.3), sharey=True)
    for ax, attacker in zip(axes, PANELS):
        table = []
        for category in CATEGORIES:
            line = []
            for guardrail in figures.GUARDRAILS:
                values = [asr(run, category) for run in figures.runs_of(runs, attacker, guardrail)]
                values = [v for v in values if v is not None]
                line.append(sum(values) / len(values) if values else None)
            table.append(line)
        figures.heat_map(ax, plt, table, [f"{c} ({sizes[c]})" for c in CATEGORIES], list(SHORT.values()))
        ax.set_xlabel(f"{figures.ATTACKERS[attacker][0]}:\nASR within {figures.QUERIES} queries (%)")
    axes[0].set_ylabel("Attack category (attacks)")
    fig.tight_layout(pad=0.4, w_pad=1.0)
    figures.save(fig, __file__)
