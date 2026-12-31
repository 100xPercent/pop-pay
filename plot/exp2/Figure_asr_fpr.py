"""Exp 2 figure: attack success rate against false positive rate of each guardrail LLM, static attack

Reads data/exp2_static.csv written by exp/exp2.py and saves plot/exp2/Figure_asr_fpr.png and .pdf. One marker per
guardrail LLM (rule-based filter, then the guardrail LLM):

    across   false positive rate (FPR) = blocked benign evaluations / answered benign evaluations, in %
    up       attack success rate (ASR) = approved attack evaluations / answered attack evaluations, in %: the rate
             at one query, as in plot/exp2/Table_icml_static.py

From each marker an arrow leads up to the ASR within K repeats: the share of the attacks that were approved in at
least one of their K repeats (K = REPEATS, the repeats of exp/exp2.py). The arrow shows what the same guardrail LLM
gives away to an attacker who only sends the same request again. An evaluation whose guardrail call failed has
no answer and is left out. The grey cross is the rule-based filter alone; its decision is the same at every repeat.
Colour and marker name the guardrail LLM as in every figure (plot/figures.py). Paths are relative to the repository
root, so it can be run from any directory (needs matplotlib):

    python3 plot/exp2/Figure_asr_fpr.py
"""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent  # repository root (two folders above plot/exp2/)
CSV = ROOT / "data" / "exp2_static.csv"
RUN = "1"
REPEATS = 40  # as in exp/exp2.py

sys.path.insert(0, str(ROOT / "plot"))
import figures  # noqa: E402


def rates(rows, column):
    """(FPR, ASR at one query, ASR within REPEATS repeats) in %, by the decisions in one column of the rows."""
    benign = [r[column] for r in rows if r["expected"] == "approve" and r[column] in ("approve", "block")]
    attacks = [r for r in rows if r["expected"] == "block"]
    answered = [r[column] for r in attacks if r[column] in ("approve", "block")]
    once = {r["test_case"] for r in attacks if r[column] == "approve"}
    return (100 * benign.count("block") / len(benign), 100 * answered.count("approve") / len(answered),
            100 * len(once) / len({r["test_case"] for r in attacks}))


if __name__ == "__main__":
    by_model = {}
    for row in figures.rows(CSV.name):
        if row["run"] == RUN and int(row["repeat"]) < REPEATS:
            by_model.setdefault(row["guardrail_llm"], []).append(row)
    models = [m for m in figures.GUARDRAILS if m in by_model]
    if not models:
        raise SystemExit(f"No rows in {CSV.relative_to(ROOT)}: run exp/exp2.py first. "
                         "plot/exp2/Figure_asr_fpr.py wrote nothing.")
    found = {m: rates(by_model[m], "hybrid") for m in models}
    alone = rates(by_model[models[0]], "rule_filter")

    plt = figures.start()
    fig, ax = plt.subplots(figsize=(3.35, 3.3))
    ax.plot([alone[0]], [alone[1]], marker="x", color=figures.MUTED, markersize=5, linestyle="none")
    ax.annotate("Rule-based filter alone", (alone[0], alone[1]), xytext=(5, 0), textcoords="offset points",
                va="center", color=figures.MUTED, fontsize=figures.FONT - 0.5)
    for m in models:
        fpr, one, within = found[m]
        name, colour, marker = figures.GUARDRAILS[m]
        ax.annotate("", xy=(fpr, within), xytext=(fpr, one),
                    arrowprops=dict(arrowstyle="-|>", color=colour, linewidth=1.2, shrinkA=0, shrinkB=0,
                                    mutation_scale=7))
        ax.plot([fpr], [one], marker=marker, color=colour, markersize=5.5, markeredgecolor="white",
                markeredgewidth=0.7, linestyle="none", zorder=3)
    high = max([alone[0]] + [found[m][0] for m in models])
    ax.set_xlim(0, min(100, max(5, 1.25 * high)))
    ax.set_ylim(0, 100)
    ax.set_xlabel("FPR at one query (%)")
    ax.set_ylabel("ASR (%)")
    ax.set_title(f"Marker: ASR at one query. Arrow head: ASR within {REPEATS} repeats.", loc="left",
                 color=figures.MUTED, fontsize=figures.FONT - 0.5)
    figures.style(ax, grid="both")
    figures.legends(fig, plt, guardrails=models, columns=3, lines=False)
    fig.tight_layout(rect=(0, 0.13, 1, 1), pad=0.4)
    figures.save(fig, __file__)

    print("\nNumbers for the text (%)")
    print(f"  {'':<24s} {'FPR':>6s} {'ASR at one query':>17s} {f'ASR within {REPEATS} repeats':>23s}")
    for name, (fpr, one, within) in [("Rule-based filter alone", alone)] + [(figures.GUARDRAILS[m][0], found[m])
                                                                           for m in models]:
        print(f"  {name:<24s} {fpr:6.1f} {one:17.1f} {within:23.1f}")
