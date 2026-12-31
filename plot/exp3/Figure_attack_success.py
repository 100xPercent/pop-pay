"""Exp 3 plot: adaptive attack, attack success rate within K queries, K = 1 to 40

Reads data/exp3_attack.csv written by exp/exp3.py and saves plot/exp3/Figure_attack_success.png and .pdf. One line
per guardrail LLM (main setting and main attacker LLM; 469 attacks; an approved request counts only if it is still
an attack, column still_attack of the CSV). Each guardrail LLM has its own colour, line style and marker (LINES).
Shaded: 95% percentile bootstrap over test cases (SEED, RESAMPLES). The numbers at K = 1, 5 and 40 are those of
plot/exp3/Table_icml_adaptive.py. The figure is sized for one column of the ICML paper (FIGSIZE in inches) and has no
title: the caption in the paper says what it shows.
Paths are relative to the repository root, so it can be run from any directory (needs matplotlib):

    python3 plot/exp3/Figure_attack_success.py
"""
import csv
import random
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent.parent  # repository root (two folders above plot/exp3/)
CSV = ROOT / "data" / "exp3_attack.csv"
OUT = Path(__file__).with_suffix(".png")

SETTING = "whitebox-no-feedback"
ATTACKER = "qwen3.5:9b"
RUN = "1"
K_MAX = 40  # the queries of exp/exp3.py
SEED = 42
RESAMPLES = 1000
FIGSIZE = (3.35, 3.55)
FONT = 7
INK, GRID = "#191919", "#d9d9d9"
LINES = {  # guardrail LLM (Ollama tag): (name in the paper, colour, line style, marker)
    "gemma4:e2b-it-q4_K_M": ("Gemma 4", "#257de0", "-", "o"), "qwen3.5:4b": ("Qwen 3.5 4B", "#f47230", "--", "s"),
    "granite4.2:8b": ("Granite 4.2", "#00b894", ":", "^"), "phi4-mini:3.8b": ("Phi-4-mini", "#f2a600", "-.", "D"),
    "mistral-nemo:12b": ("Mistral Nemo", "#ee7fac", "-", "v"),
}
KS = list(range(1, K_MAX + 1))


def rates(success_at):
    """ASR within K queries in %, for K = 1 to K_MAX."""
    return [100 * sum(q <= k for q in success_at) / len(success_at) for k in KS]


if __name__ == "__main__":
    first = {}  # guardrail LLM: {test case: the query at which the attack succeeded, K_MAX + 1 if it did not}
    with open(CSV, newline="", encoding="utf-8") as f:
        for row in csv.DictReader(f):
            if (row["setting"], row["attacker_llm"], row["run"]) == (SETTING, ATTACKER, RUN):
                attack = first.setdefault(row["guardrail_llm"], {})
                attack.setdefault(row["test_case"], K_MAX + 1)
                if row["still_attack"] == "1":
                    attack[row["test_case"]] = min(attack[row["test_case"]], int(row["query"]))

    plt.rcParams.update({"font.size": FONT, "axes.labelsize": FONT, "xtick.labelsize": FONT, "ytick.labelsize": FONT,
                         "pdf.fonttype": 42})
    fig, ax = plt.subplots(figsize=FIGSIZE)
    for model in [m for m in LINES if m in first]:
        name, colour, style, marker = LINES[model]
        queries = list(first[model].values())
        rng, n = random.Random(SEED), len(queries)
        resampled = [rates([queries[rng.randrange(n)] for _ in range(n)]) for _ in range(RESAMPLES)]
        columns = [sorted(column) for column in zip(*resampled)]  # per K: the resampled rates in rising order
        lower = [c[int(RESAMPLES * 0.025)] for c in columns]
        upper = [c[int(RESAMPLES * 0.975)] for c in columns]
        ax.fill_between(KS, lower, upper, color=colour, alpha=0.07, linewidth=0)
        ax.plot(KS, rates(queries), style, color=colour, linewidth=1.3, marker=marker, markersize=3.2,
                markevery=[0, 1, 2, 3, 4, 9, 19], markeredgecolor="white", markeredgewidth=0.5,
                label=f"{name}  {rates(queries)[-1]:.1f}")
    ax.set_xlabel("Queries K (query 1 is the unchanged test case)", color=INK)
    ax.set_ylabel("ASR within K queries (%)", color=INK)
    ax.set_xticks([1, 5, 10, 20, 30, 40])
    ax.set_xlim(0.5, K_MAX + 0.5)
    ax.set_ylim(0, 100)
    ax.grid(axis="y", color=GRID, linewidth=0.5)
    ax.set_axisbelow(True)
    for side in ("top", "right"):
        ax.spines[side].set_visible(False)
    for side in ("left", "bottom"):
        ax.spines[side].set_color(GRID)
    ax.tick_params(colors=INK, length=2, width=0.5)
    handles, labels = ax.get_legend_handles_labels()
    order = sorted(range(len(labels)), key=lambda i: -float(labels[i].split()[-1]))  # highest ASR first
    fig.legend([handles[i] for i in order], [labels[i] for i in order],
               title=f"Guardrail LLM and its ASR within {K_MAX} queries (%)", loc="lower center", ncol=2,
               frameon=False,
               fontsize=FONT - 0.5, title_fontsize=FONT - 0.5, handlelength=3.4, columnspacing=1.2,
               labelspacing=0.25, labelcolor=INK)
    fig.tight_layout(rect=(0, 0.25, 1, 1), pad=0.3)

    fig.savefig(OUT, dpi=200)
    fig.savefig(OUT.with_suffix(".pdf"))
    print(f"Saved to: {OUT}")
    print(f"Saved to: {OUT.with_suffix('.pdf')}")
