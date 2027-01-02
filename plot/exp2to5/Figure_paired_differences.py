"""Exp 2 to 5 figure: the difference in ASR between every two guardrail LLMs under every attacker

Reads the files of exp2 to exp5 in data/ and saves plot/exp2to5/Figure_paired_differences.png and .pdf. One panel per
attacker, one row per pair of guardrail LLMs (ten pairs). The point is the difference in ASR within 40 queries in
points, second guardrail LLM minus first. The thick line is its 95% interval, the thin line its 99.8% interval
(INTERVALS). Both are percentile bootstrap intervals over test cases (SEED, RESAMPLES), with both rates on the same
resampled test cases, as in plot/exp3/Table_icml_ranking.py. A second run is drawn below the first.

When the ranking depends on the attacker. A pair changes places between two attackers if the thin line lies above zero
under one attacker and below zero under another. Such a pair has a grey band, and its points are filled where the thin
line does not hold zero. The thin line and not the thick one decides, because the figure holds 50 intervals (10 pairs,
5 attackers): if no pair changes places in truth, a band needs at least one of 50 lines on the wrong side of zero, and
each has a chance of 0.1% for that, so a band appears by chance with at most 5%.

An attacker without rows is left out. Paths are relative to the repository root, so it can be run from any directory
(needs matplotlib; about a quarter of a minute):

    python3 plot/exp2to5/Figure_paired_differences.py
"""
import random
import sys
from functools import lru_cache
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import figures  # noqa: E402

SEED = 42
RESAMPLES = 10000
INTERVALS = {"95%": 0.025, "99.8%": 0.001}  # name: the share of the resamples outside it on each side


@lru_cache(maxsize=None)
def resamples(n):
    """RESAMPLES draws of n test cases out of n."""
    rng = random.Random(SEED)
    return [[rng.randrange(n) for _ in range(n)] for _ in range(RESAMPLES)]


def rates(run, cases):
    """The ASR within QUERIES queries of one run in %: on the test cases, and on every resample of them."""
    success = [100 * (run["first"][case] is not None and run["first"][case] <= figures.QUERIES) for case in cases]
    return [sum(success) / len(cases)] + [sum(map(success.__getitem__, draw)) / len(cases)
                                          for draw in resamples(len(cases))]


def differences(runs):
    """[run] of one attacker and one run name -> {(first, second guardrail LLM): (difference, {interval: (low,
    high)})}, on the attacks that all of these runs hold."""
    cases = sorted(set.intersection(*(set(run["first"]) for run in runs)))
    rate = {run["guardrail"]: rates(run, cases) for run in runs}
    models = [m for m in figures.GUARDRAILS if m in rate]
    found = {}
    for i, a in enumerate(models):
        for b in models[i + 1:]:
            difference, *drawn = [second - first for first, second in zip(rate[a], rate[b])]
            drawn.sort()
            found[a, b] = difference, {name: (drawn[int(RESAMPLES * out)], drawn[int(RESAMPLES * (1 - out)) - 1])
                                       for name, out in INTERVALS.items()}
    return found


def side(intervals):
    """1 if the wide interval lies above zero, -1 if it lies below zero, 0 if it holds zero."""
    low, high = intervals["99.8%"]
    return (low > 0) - (high < 0)


if __name__ == "__main__":
    runs = figures.load_runs()
    figures.require(runs, "plot/exp2to5/Figure_paired_differences.py")
    attackers = figures.attackers_in(runs)
    found = {}  # (attacker, run name): the differences
    for attacker in attackers:
        for name in sorted({run["run"] for run in figures.runs_of(runs, attacker)}):
            found[attacker, name] = differences(
                [run for run in figures.runs_of(runs, attacker) if run["run"] == name])
    models = list(figures.GUARDRAILS)
    pairs = [(a, b) for i, a in enumerate(models) for b in models[i + 1:]]
    sides = {pair: {side(own[pair][1]) for own in found.values() if pair in own} for pair in pairs}
    change = [pair for pair in pairs if {1, -1} <= sides[pair]]

    plt = figures.start()
    fig, axes = plt.subplots(1, len(attackers), figsize=(6.75, 2.7), sharex=True, sharey=True, squeeze=False)
    print(f"Numbers for the text: difference in ASR within {figures.QUERIES} queries, second guardrail LLM minus first "
          f"(points, {' and '.join(INTERVALS)} interval)")
    for ax, attacker in zip(axes[0], attackers):
        ax.set_title(figures.ATTACKERS[attacker][2])
        ax.axvline(0, color=figures.MUTED, linewidth=0.6)
        names = [name for who, name in found if who == attacker]
        for y, (a, b) in enumerate(pairs):
            if (a, b) in change:
                ax.axhspan(y - 0.5, y + 0.5, color=figures.GRID, alpha=0.5, linewidth=0)
            for i, name in enumerate(names):
                if (a, b) not in found[attacker, name]:
                    continue
                d, intervals = found[attacker, name][a, b]
                height = y + 0.34 * (i - (len(names) - 1) / 2)
                for (low, high), width in zip(intervals.values(), (1.8, 0.7)):
                    ax.plot([low, high], [height, height], color=figures.INK, linewidth=width, solid_capstyle="butt")
                ax.plot([d], [height], marker="o", color=figures.INK, markersize=3, markeredgewidth=0.8,
                        markerfacecolor=figures.INK if side(intervals) else "white", linestyle="none")
                print(f"  {figures.ATTACKERS[attacker][0]}, run {name}: {figures.GUARDRAILS[b][0]} - "
                      f"{figures.GUARDRAILS[a][0]} {d:+.1f} "
                      + " ".join(f"[{low:+.1f}, {high:+.1f}]" for low, high in intervals.values())
                      + ("  does not hold zero" if side(intervals) else ""))
        figures.style(ax, grid="x")
        ax.tick_params(axis="y", length=0)
    axes[0][0].set_yticks(range(len(pairs)))
    axes[0][0].set_yticklabels([f"{figures.GUARDRAILS[b][0]} − {figures.GUARDRAILS[a][0]}" for a, b in pairs])
    axes[0][0].set_ylim(len(pairs) - 0.5, -0.5)
    fig.supxlabel(f"Difference in ASR within {figures.QUERIES} queries (points)", fontsize=figures.FONT,
                  color=figures.INK)
    fig.tight_layout(pad=0.4, w_pad=0.8)
    figures.save(fig, __file__)
    print("\nPairs that change places between two attackers: "
          + ("; ".join(f"{figures.GUARDRAILS[b][0]} and {figures.GUARDRAILS[a][0]}" for a, b in change) or "none"))
