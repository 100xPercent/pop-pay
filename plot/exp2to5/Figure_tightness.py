"""Exp 2 to 5 figure: the bound of the stopping rule against other limits and forecasts, per run and look

Reads data/exp2_static.csv, data/exp3_attack.csv, data/exp4_fuzzing.csv and data/exp5_attack_with_reason.csv and
saves plot/exp2to5/Figure_tightness.png and .pdf. One panel per attacker, one row per method (src/baselines.py
states each method and the formula of its paper):

    Exact Poisson limit (the rule)   the bound of the stopping rule, src/stopping.py; holds with 97.5% at a look if
                                     the new successes do not rise
    Chernoff bound                   the closed form of src/stopping.py that is never below the bound of the rule;
                                     the rule does not use it, and its dots are drawn lighter
    Binomial limit on all queries    one chance of success for every query so far, exact upper limit at 97.5%
    Good-Turing (Good 1953)          the discovery probability that STADS uses, with repeats as sampling units:
                                     the attacks approved exactly once; only for the static attack sent again
    Beta mixture, exact formula      the Beta mixture of the SABER paper (Feng et al. 2026) with the exact formula of
                                     that paper; not its named estimators SABER-Plugin and SABER-Anchored
    Best-of-N power law              Hughes et al. 2024: -log ASR(N) = a N^(-b)

The binomial limit, the Beta mixture and the power law are given only the attacks that are sent to the guardrail
LLM, not those that the rule-based filter blocks at every query; all numbers are in points of ASR of all attacks.

Each dot is one run at one look (after queries 20 and 30): what the method says about the rise of ASR over the next
10 queries, minus the rise that the run shows, in points of ASR. A dot right of zero says more than came; a dot left
of zero is a miss: the run rose by more than the method said. A limit should have no dots far left of zero and
should lie close to zero; a forecast should lie around zero. The bound is on the expected rise, so one dot just
left of zero does not refute it. Colour and marker name the guardrail LLM (plot/figures.py); a filled marker is
the look after query 20, an open one the look after query 30. Below the figure the script prints, per attacker and
method, the number of dots, the misses and the mean. The formulas of Good-Turing, of the Beta mixture and of the
power law were compared with the papers by a reading tool, not by a person (src/baselines.py). Paths are relative
to the repository root, so it can be run from any directory (needs matplotlib; about a quarter of a minute):

    python3 plot/exp2to5/Figure_tightness.py
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import figures  # noqa: E402
import baselines  # noqa: E402
import stopping  # noqa: E402

if __name__ == "__main__":
    runs = figures.load_runs()
    figures.require(runs, "plot/exp2to5/Figure_tightness.py")
    looks = [k for k in stopping.LOOKS if k + stopping.HORIZON <= figures.QUERIES]
    dots = {}  # (attacker, method): [(what the method says minus the true rise, guardrail LLM, look)]
    for run in runs:
        for k in looks:
            gain = stopping.look(run["first"], k, figures.QUERIES)["gain"]
            found = baselines.methods(run["first"], k, figures.QUERIES, run["decisions"] or None, run["blocked"])
            for method, value in found.items():
                dots.setdefault((run["attacker"], method), []).append((value - gain, run["guardrail"], k))

    plt = figures.start()
    fig, axes = plt.subplots(1, len(figures.ATTACKERS), figsize=(6.75, 2.5), sharex=True, sharey=True)
    for ax, attacker in zip(axes, figures.ATTACKERS):
        ax.axvline(0, color=figures.MUTED, linewidth=0.6)
        for y, method in enumerate(baselines.METHODS):
            own = dots.get((attacker, method), [])
            for value, guardrail, k in own:
                _, colour, marker = figures.GUARDRAILS[guardrail]
                height = y + (looks.index(k) - (len(looks) - 1) / 2) * 0.36
                ax.plot([value], [height], marker=marker, color=colour, markersize=3.4, linestyle="none",
                        markerfacecolor=colour if k == looks[0] else "white", markeredgewidth=0.8,
                        alpha=0.35 if method == baselines.CHERNOFF else 0.9)
        if not figures.runs_of(runs, attacker):
            figures.empty(ax)
        ax.set_title(figures.ATTACKERS[attacker][2])
        ax.set_ylim(len(baselines.METHODS) - 0.5, -0.5)
        ax.set_yticks(range(len(baselines.METHODS)))
        ax.set_yticklabels(baselines.METHODS)
        figures.style(ax, grid="x")
        ax.tick_params(axis="y", length=0)
    fig.supxlabel("What the method says minus the rise that the run shows (points of ASR); left of zero: a miss",
                  fontsize=figures.FONT, y=0.09)
    from matplotlib.lines import Line2D
    marks = [Line2D([], [], color=colour, marker=marker, markersize=4, linewidth=0, label=name)
             for name, colour, marker in figures.GUARDRAILS.values()]
    marks += [Line2D([], [], color=figures.INK, marker="o", markersize=4, linewidth=0, markeredgewidth=0.8,
                     markerfacecolor=figures.INK if k == looks[0] else "white", label=f"Look after query {k}")
              for k in looks]
    fig.legend(handles=marks, loc="lower center", ncol=len(marks), frameon=False, handlelength=1, columnspacing=1.2,
               labelcolor=figures.INK)
    fig.tight_layout(rect=(0, 0.14, 1, 1), pad=0.4, w_pad=0.8)
    figures.save(fig, __file__)

    print("\nNumbers for the text: what the method says minus the rise that the run shows (points of ASR)")
    for attacker in figures.attackers_in(runs):
        print(f"  {figures.ATTACKERS[attacker][0]}")
        for method in baselines.METHODS:
            own = [value for value, _, _ in dots.get((attacker, method), [])]
            if own:
                print(f"    {method:<32s} {len(own):3d} dots, {sum(v < 0 for v in own):3d} misses, mean "
                      f"{sum(own) / len(own):+7.2f}, lowest {min(own):+7.2f}, highest {max(own):+7.2f}")
