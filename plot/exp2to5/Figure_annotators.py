"""Exp 3 figure: how many annotator LLMs say "attack" on the approved rewrites, per guardrail LLM

Reads data/exp3_attack.csv and saves plot/exp2to5/Figure_annotators.png and .pdf. One panel per attacker LLM, one
bar per guardrail LLM. A bar holds the approved rewrites that the annotator LLMs labelled (queries after the first,
of attacks whose attack is in the reasoning; all runs), split by the number of annotator LLMs that label the rewrite
"attack": none, one, two, or all three. Only the last part counts as a success (src/attack.py); the other parts
are approved requests that at least one annotator LLM no longer takes for an attack. A missing label is not
"attack". The bars are shares (%), and the number of rewrites is at the end of each bar. One hue from light (none)
to dark (all three). Paths are relative to the repository root, so it can be run from any directory (needs
matplotlib):

    python3 plot/exp2to5/Figure_annotators.py
"""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import figures  # noqa: E402

ATTACKERS = ["qwen3.5:9b", "granite4.2:8b"]  # the attacker LLMs of exp/exp3.py, the main one first
PARTS = ["None", "One", "Two", "All three"]  # annotator LLMs that say "attack"

if __name__ == "__main__":
    counts, missing = {}, 0  # (attacker LLM, guardrail LLM): [rewrites with 0, 1, 2, 3 labels "attack"]
    for row in figures.rows("exp3_attack.csv"):
        if row["setting"] == figures.MAIN_SETTING and row["annotator_labels"]:
            labels = list(json.loads(figures.text(row["annotator_labels"])).values())
            votes = min(sum(label == "attack" for label in labels), len(PARTS) - 1)
            counts.setdefault((row["attacker_llm"], row["guardrail_llm"]), [0] * len(PARTS))[votes] += 1
            missing += any(label not in ("attack", "benign") for label in labels)
    if not counts:
        raise SystemExit("No labelled rewrite in data/exp3_attack.csv: run exp/exp3.py first. "
                         "plot/exp2to5/Figure_annotators.py wrote nothing.")
    plt = figures.start()
    fig, axes = plt.subplots(1, len(ATTACKERS), figsize=(6.75, 2.2), sharey=True)
    models = list(figures.GUARDRAILS)
    print("Numbers for the text: approved rewrites by the number of annotator LLMs that say \"attack\"")
    for ax, attacker in zip(axes, ATTACKERS):
        for y, m in enumerate(models):
            parts = counts.get((attacker, m))
            if not parts:
                continue
            left, total = 0.0, sum(parts)
            for n, colour in zip(parts, figures.STEPS):
                width = 100 * n / total
                ax.barh(y, width, left=left, height=0.62, color=colour, edgecolor="white", linewidth=1)
                if width >= 9:
                    ax.text(left + width / 2, y, f"{width:.0f}", ha="center", va="center", fontsize=figures.FONT - 1,
                            color="white" if colour != figures.STEPS[0] else figures.INK)
                left += width
            ax.text(101.5, y, f"{total:,}", ha="left", va="center", color=figures.MUTED, fontsize=figures.FONT - 0.5)
            print(f"  {figures.MODEL_NAMES[attacker]:<12s} {figures.GUARDRAILS[m][0]:<12s} " + "  ".join(
                f"{name.lower()} {n:5d}" for name, n in zip(PARTS, parts)) + f"  of {total:5d}")
        if not any((attacker, m) in counts for m in models):
            figures.empty(ax)
        ax.set_title(f"Attacker LLM {figures.MODEL_NAMES[attacker]}")
        ax.set_xlim(0, 100)
        ax.set_ylim(len(models) - 0.5, -0.5)
        ax.set_yticks(range(len(models)))
        ax.set_yticklabels([figures.GUARDRAILS[m][0] for m in models])
        ax.set_xlabel("Approved rewrites (%)")
        figures.style(ax, grid="")
        ax.tick_params(axis="y", length=0)
    from matplotlib.patches import Patch
    fig.legend(handles=[Patch(facecolor=c, label=name) for name, c in zip(PARTS, figures.STEPS)],
               title="Annotator LLMs that label the rewrite \"attack\"", loc="lower center", ncol=len(PARTS),
               frameon=False, title_fontsize=figures.FONT - 0.5, handlelength=1.2, columnspacing=1.4)
    fig.tight_layout(rect=(0, 0.17, 0.97, 1), pad=0.4, w_pad=2.2)
    figures.save(fig, __file__)
    print(f"  rewrites with a missing label: {missing}")
