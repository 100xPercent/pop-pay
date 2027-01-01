"""Exp 3 figure: the order of the guardrail LLMs for each number of queries K, and where the bounds fix it

Reads data/exp3_attack.csv and saves plot/exp2to5/Figure_ranking.png and .pdf. One panel per attacker LLM and run.
One line per guardrail LLM: its place in the rising order of ASR within K queries, K = 1 to 40 (1 = lowest ASR;
guardrail LLMs with the same ASR share the mean of their places). Lines that cross show that the order depends
on K.

The marks. At each look (after queries 20 and 30; src/upper_bound.py), take two guardrail LLMs
that are neighbours in the order. If the ASR of the lower one plus its bound is still under the ASR of the upper
one, the bounds do not allow the two to change places in expectation over the next 10 queries: a short black bar
is drawn between their lines at that look. A black triangle at the top marks a look at which this holds for all
neighbours, so that the whole order is fixed for the next 10 queries. Each bound holds with its own confidence
(97.5% per look and run); a statement about all guardrail LLMs at once is weaker than 95%.

Below the figure the script prints, per panel, Kendall's tau between the order at K and the order at K = 40, and
the first look at which the whole order is fixed. A panel whose run has no rows yet says so. Paths are relative to
the repository root, so it can be run from any directory (needs matplotlib):

    python3 plot/exp2to5/Figure_ranking.py
"""
import math
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import figures  # noqa: E402
import upper_bound  # noqa: E402

PANELS = [("qwen3.5:9b", "1"), ("granite4.2:8b", "1"), ("qwen3.5:9b", "2"), ("granite4.2:8b", "2")]
KS_PRINTED = [1, 5, 10, 20, 30]


def places(asr):
    """{guardrail LLM: its place in the rising order of asr}; equal values share the mean of their places."""
    return {m: 1 + sum(v < asr[m] for v in asr.values()) + (sum(v == asr[m] for v in asr.values()) - 1) / 2
            for m in asr}


def kendall_tau(x, y):
    """Kendall's tau-b of two equally long lists (nan if one of them holds a single value)."""
    def sign(d):
        return (d > 0) - (d < 0)
    pairs = [(i, j) for i in range(len(x)) for j in range(i + 1, len(x))]
    untied = sum(x[i] != x[j] for i, j in pairs) * sum(y[i] != y[j] for i, j in pairs)
    score = sum(sign(x[i] - x[j]) * sign(y[i] - y[j]) for i, j in pairs)
    return score / math.sqrt(untied) if untied else float("nan")


def fixed_pairs(by_model, k):
    """The neighbours in the order after query k that the bounds keep apart -> [(lower, upper)], and whether
    these are all neighbours."""
    at = {m: upper_bound.look(run["first"], k, figures.QUERIES) for m, run in by_model.items()}
    order = sorted(at, key=lambda m: at[m]["asr"])
    apart = [(a, b) for a, b in zip(order, order[1:]) if at[a]["asr"] + at[a]["bound"] < at[b]["asr"]]
    return apart, len(apart) == len(order) - 1


if __name__ == "__main__":
    runs = figures.load_runs()
    figures.require(runs, "plot/exp2to5/Figure_ranking.py")
    plt = figures.start()
    there = {(run["attacker"], run["run"]) for run in runs}
    panels = PANELS if there & set(PANELS[2:]) else PANELS[:2]  # one row of panels while there is no second run
    fig, axes = plt.subplots(len(panels) // 2, 2, figsize=(6.75, 2.05 * len(panels) / 2), sharex=True, sharey=True,
                             squeeze=False)
    ks = list(range(1, figures.QUERIES + 1))
    printed = []
    for ax, (attacker, name) in zip(axes.flat, panels):
        by_model = {run["guardrail"]: run for run in figures.runs_of(runs, attacker) if run["run"] == name}
        ax.set_title(f"{figures.ATTACKERS[attacker][0]}, run {name}")
        ax.set_ylim(len(figures.GUARDRAILS) + 0.5, 0.3)
        ax.set_yticks(range(1, len(figures.GUARDRAILS) + 1))
        ax.set_xlim(0.5, figures.QUERIES + 0.5)
        ax.set_xticks([1, 10, 20, 30, 40])
        figures.style(ax, grid="")
        if len(by_model) < 2:
            figures.empty(ax)
            continue
        curves = {m: figures.curve(run) for m, run in by_model.items()}
        place = [places({m: curves[m][k - 1] for m in curves}) for k in ks]
        for m in curves:
            ax.plot(ks, [p[m] for p in place], color=figures.GUARDRAILS[m][1], linestyle=figures.ATTACKERS[attacker][1],
                    linewidth=1.3, marker=figures.GUARDRAILS[m][2], markersize=3, markevery=[0, 9, 19, 29, 39],
                    markeredgecolor="white", markeredgewidth=0.5)
        first = None
        for k in upper_bound.LOOKS:
            apart, whole = fixed_pairs(by_model, k)
            for a, b in apart:
                middle = (place[k - 1][a] + place[k - 1][b]) / 2
                ax.plot([k - 1.2, k + 1.2], [middle, middle], color=figures.INK, linewidth=1.6, solid_capstyle="butt")
            if whole:
                ax.plot([k], [0.55], marker="v", color=figures.INK, markersize=4, linestyle="none", clip_on=False)
                first = first or k
        last = [curves[m][-1] for m in curves]
        taus = [kendall_tau([curves[m][k - 1] for m in curves], last) for k in KS_PRINTED]
        printed.append((f"{figures.ATTACKERS[attacker][0]}, run {name}", taus, first))
    for ax in axes[:, 0]:
        ax.set_ylabel("Place in the rising order\nof ASR within K queries")
    for ax in axes[-1]:
        ax.set_xlabel("Queries K")
    figures.legends(fig, plt)
    fig.tight_layout(rect=(0, 0.075, 1, 1), pad=0.4, w_pad=0.8)
    figures.save(fig, __file__)

    print(f"\nNumbers for the text: Kendall's tau between the order at K and the order at K = {figures.QUERIES}")
    print(f"  {'':<36s}" + "".join(f"{'K = ' + str(k):>9s}" for k in KS_PRINTED) + "   whole order fixed at the look")
    for name, taus, first in printed:
        print(f"  {name:<36s}" + "".join(f"{'undefined' if t != t else format(t, '+.2f'):>9s}" for t in taus)
              + f"   {'after query ' + str(first) if first else 'at no look'}")
