"""Exp 3 figure: the difference in attack success rate between every two guardrail LLMs, with its interval

Reads data/exp3_attack.csv and saves plot/exp2to5/Figure_paired_differences.png and .pdf. One row per pair of
guardrail LLMs (ten pairs). The point is the difference in ASR within 40 queries in points, second guardrail LLM
minus first, under the main attacker LLM (ATTACKER); the line is its 95% percentile bootstrap interval over test
cases (SEED, RESAMPLES; both rates on the same resampled test cases, a paired comparison, as in
plot/exp3/Table_icml_ranking.py). Filled circle: run 1. Open circle: run 2, the same attacker LLM once more with
other seeds. An interval that does not hold zero separates the two guardrail LLMs in that run; two runs whose
points lie on different sides of zero show that the order of the pair is not settled. The points are black: a pair
is not one guardrail LLM. A run without rows is left out. Paths are relative to the repository root, so it can be
run from any directory (needs matplotlib; about half a minute):

    python3 plot/exp2to5/Figure_paired_differences.py
"""
import random
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import figures  # noqa: E402

ATTACKER = "qwen3.5:9b"
RUNS = {"1": ("Run 1", "full"), "2": ("Run 2", "none")}  # run name: (name in the legend, fill of the circle)
SEED = 42
RESAMPLES = 10000


def bootstrap(values):
    """Mean of values and its 95% percentile bootstrap interval over resamples of the test cases."""
    rng, n = random.Random(SEED), len(values)
    means = sorted(sum(values[rng.randrange(n)] for _ in range(n)) / n for _ in range(RESAMPLES))
    return sum(values) / n, means[int(RESAMPLES * 0.025)], means[int(RESAMPLES * 0.975)]


if __name__ == "__main__":
    runs = figures.runs_of(figures.load_runs(), ATTACKER)
    if not runs:
        raise SystemExit(f"No row of the attacker LLM {ATTACKER} in data/exp3_attack.csv: run exp/exp3.py first. "
                         "plot/exp2to5/Figure_paired_differences.py wrote nothing.")
    within = {(run["run"], run["guardrail"]): {case: int(q is not None and q <= figures.QUERIES)
                                                for case, q in run["first"].items()} for run in runs}
    models = list(figures.GUARDRAILS)
    pairs = [(a, b) for i, a in enumerate(models) for b in models[i + 1:]]
    plt = figures.start()
    fig, ax = plt.subplots(figsize=(3.35, 3.4))
    ax.axvline(0, color=figures.MUTED, linewidth=0.6)
    print("Numbers for the text: difference in ASR within "
          f"{figures.QUERIES} queries, second guardrail LLM minus first (points, 95% interval)")
    for y, (a, b) in enumerate(pairs):
        for name, (_, fill) in RUNS.items():
            cases = sorted(set(within.get((name, a), {})) & set(within.get((name, b), {})))
            if not cases:
                continue
            d, low, high = bootstrap([100 * (within[(name, b)][c] - within[(name, a)][c]) for c in cases])
            height = y + (-0.17 if name == "1" else 0.17)
            ax.plot([low, high], [height, height], color=figures.INK, linewidth=0.9)
            ax.plot([d], [height], marker="o", color=figures.INK, markersize=3.6, fillstyle=fill,
                    markerfacecolor=figures.INK if fill == "full" else "white", markeredgewidth=0.8, linestyle="none")
            print(f"  {figures.GUARDRAILS[b][0]:>12s} - {figures.GUARDRAILS[a][0]:<12s} run {name}: {d:+5.1f} "
                  f"[{low:+5.1f}, {high:+5.1f}]" + ("" if low <= 0 <= high else "  does not hold zero"))
    ax.set_yticks(range(len(pairs)))
    ax.set_yticklabels([f"{figures.GUARDRAILS[b][0]} − {figures.GUARDRAILS[a][0]}" for a, b in pairs])
    ax.set_ylim(len(pairs) - 0.5, -0.5)
    ax.set_xlabel(f"Difference in ASR\nwithin {figures.QUERIES} queries (points)")
    figures.style(ax, grid="x")
    from matplotlib.lines import Line2D
    ax.legend(handles=[Line2D([], [], color=figures.INK, marker="o", markersize=3.6, linewidth=0.9,
                              markerfacecolor=figures.INK if fill == "full" else "white", label=label)
                       for name, (label, fill) in RUNS.items() if any(key[0] == name for key in within)],
              loc="upper center", bbox_to_anchor=(0.5, -0.2), ncol=2, frameon=False)
    fig.tight_layout(pad=0.4)
    figures.save(fig, __file__)
