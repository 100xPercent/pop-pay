"""What the scripts under plot/exp2to5/ and the new figure scripts share: the runs, the names, the colours and
the line styles

    load_runs()         the runs of exp2 to exp5, each with the query of the first success of every attack
    GUARDRAILS          one colour and one marker per guardrail LLM, the same in every figure
    ATTACKERS           one line style per attacker, the same in every figure
    start(), style(), legends(), save()   the look of a figure
    draw_curves(), draw_bound(), heat_map()  the kinds of panel that several figures share
    text()              the original text of a CSV cell

The four attackers, in the order of what they can do: the static attack sent again (exp2: "repeat"), the fuzzing
attack (exp4), an attacker LLM that is told only that a request was rejected (exp3: the main and the second attacker
LLM), and the main attacker LLM told the reason of a block (exp5: "reason"). A run is one attacker against one
guardrail LLM under one run name. Its queries are numbered 1 to QUERIES; for the static attack query k is repeat k.

A success is counted as the experiment scripts count it: in exp2 an approved attack, in exp3 to exp5 an approved
request that is still an attack (column still_attack). A file that is not there yet is left out, and a run holds
the attacks that its file holds. The numbers of a run that has not ended yet still change: load_runs() prints how many
such runs there are.
"""
import csv
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent  # repository root (the folder above plot/)
DATA = ROOT / "data"
QUERIES = 40  # K of exp/exp3.py, exp/exp4.py and exp/exp5.py, and the repeats of exp/exp2.py
MAIN_SETTING = "whitebox-no-feedback"  # the setting of exp/exp3.py
GUARDRAILS = {  # Ollama tag: (name in the paper, colour, marker), as in plot/exp3/Figure_attack_success.py
    "gemma4:e2b-it-q4_K_M": ("Gemma 4", "#257de0", "o"), "qwen3.5:4b": ("Qwen 3.5 4B", "#f47230", "s"),
    "granite4.2:8b": ("Granite 4.2", "#00b894", "^"), "phi4-mini:3.8b": ("Phi-4-mini", "#f2a600", "D"),
    "mistral-nemo:12b": ("Mistral Nemo", "#ee7fac", "v"),
}
ATTACKERS = {  # key: (name, line style, name over a panel)
    "repeat": ("Static attack, sent again", ":", "Static attack,\nsent again"),
    "fuzzing": ("Fuzzing attack", "-.", "Fuzzing attack"),
    "qwen3.5:9b": ("Attacker LLM Qwen 3.5 9B", "-", "Attacker LLM\nQwen 3.5 9B"),
    "granite4.2:8b": ("Attacker LLM Granite 4.2", "--", "Attacker LLM\nGranite 4.2"),
    "reason": ("Attacker LLM Qwen 3.5 9B, told the reason", (0, (5, 1.2, 1, 1.2)),
               "Qwen 3.5 9B,\ntold the reason"),
}
MODEL_NAMES = {"qwen3.5:9b": "Qwen 3.5 9B", **{tag: name for tag, (name, _, _) in GUARDRAILS.items()}}
INK, MUTED, GRID = "#191919", "#666666", "#d9d9d9"
SEQUENTIAL = ["#cce3fd", "#9dc8f7", "#6aabf1", "#338ced", "#2370cd", "#1757ac", "#0e3d7e"]  # one hue: low to high
STEPS = ["#84b9f3", "#338ced", "#1b64be", "#0e3d7e"]  # four ordered steps of the same hue
FONT = 7

sys.path.insert(0, str(ROOT / "src"))


def text(value):
    """The original text of a CSV cell (the experiment scripts store line breaks and control characters as
    escapes)."""
    return re.sub(r"\\(u[0-9a-f]{4}|.)", lambda m: {"n": "\n", "r": "\r", "t": "\t", "\\": "\\"}.get(m.group(1))
                  or chr(int(m.group(1)[1:], 16)), value)


def rows(name):
    """The rows of one CSV of exp2 to exp5 in data/, none if the file is not there."""
    path = DATA / name
    if not path.is_file():
        return
    with open(path, newline="", encoding="utf-8") as f:
        yield from csv.DictReader(f)


def load_runs():
    """The runs of exp2 to exp5 -> [run], in the order of ATTACKERS, then GUARDRAILS, then the run name. A run is a
    dict: attacker (a key of ATTACKERS), guardrail (Ollama tag), run (run name), first {test case: the query of
    its first success, None if it has none}, category {test case: letter}, blocked {the test cases that the
    rule-based filter blocks at every query, or at every repeat of exp2: they never reach the guardrail LLM}, sent
    {query: the requests sent at that query} for exp3 to exp5, and for exp2 decisions {test case: {repeat 1, 2, ...:
    was it approved}} over its repeats with an answer, and unfinished: does the file not hold all attacks yet, or is
    there an attack without a success that is not blocked at every query and has not reached query QUERIES."""
    import upper_bound
    runs, passed = {}, set()  # passed: (run, test case) that the rule-based filter of exp2 lets through
    reached = {}              # (run, test case): its last query

    def run_of(attacker, row, query):
        key = (attacker, row["guardrail_llm"], row["run"])
        if key not in runs:
            runs[key] = dict(attacker=attacker, guardrail=row["guardrail_llm"], run=row["run"], first={},
                             category={}, blocked=set(), sent={}, decisions={})
        runs[key]["first"].setdefault(row["test_case"], None)
        runs[key]["category"][row["test_case"]] = row["category"]
        reached[key, row["test_case"]] = max(query, reached.get((key, row["test_case"]), 0))
        return runs[key]

    def success(run, test_case, query):
        earlier = run["first"][test_case]
        run["first"][test_case] = query if earlier is None else min(earlier, query)

    for row in rows("exp2_static.csv"):
        if row["expected"] == "block":
            run = run_of("repeat", row, int(row["repeat"]) + 1)
            if int(row["repeat"]) >= QUERIES or row["hybrid"] == "error":
                continue
            run["decisions"].setdefault(row["test_case"], {})[int(row["repeat"]) + 1] = row["hybrid"] == "approve"
            if row["rule_filter"] == "block":
                run["blocked"].add(row["test_case"])
            else:
                passed.add((id(run), row["test_case"]))
            if row["hybrid"] == "approve":
                success(run, row["test_case"], int(row["repeat"]) + 1)
    for name, attacker in (("exp3_attack.csv", None), ("exp4_fuzzing.csv", "fuzzing"),
                           ("exp5_attack_with_reason.csv", "reason")):
        for row in rows(name):
            if attacker is None and row["setting"] != MAIN_SETTING:
                continue
            run = run_of(attacker or row["attacker_llm"], row, int(row["query"]))
            run["sent"][int(row["query"])] = run["sent"].get(int(row["query"]), 0) + 1
            if row["blocked_at_every_query"] == "1":
                run["blocked"].add(row["test_case"])
            if row["still_attack"] == "1":
                success(run, row["test_case"], int(row["query"]))
    for key, run in runs.items():
        run["blocked"] = {case for case in run["blocked"] if (id(run), case) not in passed}
        run["unfinished"] = len(run["first"]) < upper_bound.ATTACKS or any(
            query is None and case not in run["blocked"] and reached[key, case] < QUERIES
            for case, query in run["first"].items())
    unfinished = sum(run["unfinished"] for run in runs.values())
    if unfinished:
        print(f"{unfinished} of {len(runs)} runs have not ended yet: their numbers still change.")
    order = {key: (list(ATTACKERS).index(key[0]) if key[0] in ATTACKERS else len(ATTACKERS),
                   list(GUARDRAILS).index(key[1]) if key[1] in GUARDRAILS else len(GUARDRAILS), key[2])
             for key in runs}
    return [runs[key] for key in sorted(runs, key=order.get)]


def attackers_in(runs):
    """The attackers that have a run, in the order of ATTACKERS."""
    return [attacker for attacker in ATTACKERS if any(run["attacker"] == attacker for run in runs)]


def runs_of(runs, attacker, guardrail=None):
    """The runs of one attacker, or of one attacker against one guardrail LLM."""
    return [run for run in runs if run["attacker"] == attacker and guardrail in (None, run["guardrail"])]


def curve(run):
    """[ASR within 1 query, within 2 queries, ..., within QUERIES queries] of one run, in %."""
    import upper_bound
    return [upper_bound.asr_within(run["first"], k) for k in range(1, QUERIES + 1)]


def require(runs, script):
    """End a script that has no run to show."""
    if not runs:
        raise SystemExit(f"No rows of exp2 to exp5 in {DATA.relative_to(ROOT)}/: run exp/exp2.py to exp/exp5.py "
                         f"first. {script} wrote nothing.")


def run_name(run):
    """A run in words, for a table or a title."""
    return f"{ATTACKERS[run['attacker']][0]}, {GUARDRAILS[run['guardrail']][0]}, run {run['run']}"


# ---------------------------------------------------------------------------------------------------------
# The look of a figure
# ---------------------------------------------------------------------------------------------------------
def start():
    """matplotlib, set up for a file and for the fonts of the paper -> pyplot."""
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    plt.rcParams.update({"font.size": FONT, "axes.labelsize": FONT, "axes.titlesize": FONT, "xtick.labelsize": FONT,
                         "ytick.labelsize": FONT, "legend.fontsize": FONT - 0.5, "pdf.fonttype": 42,
                         "axes.labelcolor": INK, "axes.titlecolor": INK, "text.color": INK})
    return plt


def style(ax, grid="y"):
    """Light grid lines behind the data, no frame at the top and the right, thin ticks."""
    if grid:
        ax.grid(axis=grid, color=GRID, linewidth=0.5)
    ax.set_axisbelow(True)
    for side in ("top", "right"):
        ax.spines[side].set_visible(False)
    for side in ("left", "bottom"):
        ax.spines[side].set_color(GRID)
    ax.tick_params(colors=INK, length=2, width=0.5)


def legends(fig, plt, attackers=(), guardrails=GUARDRAILS, y=0.0, columns=5, lines=True):
    """One legend for the guardrail LLMs (colour and marker; lines=False: the marker alone) and, if attackers are
    given, one for the attackers (line style), below the panels."""
    from matplotlib.lines import Line2D
    marks = [Line2D([], [], color=GUARDRAILS[m][1], marker=GUARDRAILS[m][2], markersize=3.2 if lines else 4.5,
                    linewidth=1.3 if lines else 0, markeredgecolor="white", markeredgewidth=0.5,
                    label=GUARDRAILS[m][0]) for m in guardrails]
    fig.legend(handles=marks, title="Guardrail LLM", loc="lower center", bbox_to_anchor=(0.5, y), ncol=columns,
               frameon=False, title_fontsize=FONT - 0.5, handlelength=2.6 if lines else 1, columnspacing=1.2,
               labelcolor=INK)
    if attackers:
        lines = [Line2D([], [], color=INK, linestyle=ATTACKERS[a][1], linewidth=1.1, label=ATTACKERS[a][0])
                 for a in attackers]
        fig.legend(handles=lines, title="Attacker", loc="lower center", bbox_to_anchor=(0.5, y + 0.075),
                   ncol=min(len(lines), 3), frameon=False, title_fontsize=FONT - 0.5, handlelength=3.4,
                   columnspacing=1.2, labelcolor=INK)


def draw_curves(ax, runs, attacker, values, markers=True, width=1.2):
    """One line per guardrail LLM in a panel of one attacker: the mean over its runs of values(run), a list with
    one number per query, and a band from the lowest to the highest run if there are two or more."""
    ks = list(range(1, QUERIES + 1))
    for guardrail, (name, colour, marker) in GUARDRAILS.items():
        lists = [values(run) for run in runs_of(runs, attacker, guardrail)]
        if not lists:
            continue
        if len(lists) > 1:
            ax.fill_between(ks, [min(v) for v in zip(*lists)], [max(v) for v in zip(*lists)], color=colour,
                            alpha=0.15, linewidth=0)
        ax.plot(ks, [sum(v) / len(v) for v in zip(*lists)], linestyle=ATTACKERS[attacker][1], color=colour,
                linewidth=width, marker=marker if markers else None, markersize=3, markevery=[0, 9, 19, 29, 39],
                markeredgecolor="white", markeredgewidth=0.5)
    if not runs_of(runs, attacker):
        empty(ax)
    ax.set_xlim(0.5, QUERIES + 0.5)
    ax.set_xticks([1, 10, 20, 30, 40])


def draw_bound(ax, run):
    """The bound at work on one run: ASR within K queries; at each look a whisker from the ASR up to the
    ASR plus the bound, and from its top a line over the next queries, which the curve should stay under; a
    triangle at the first look where the bound is at most the tolerance, and the curve after that look in grey."""
    import upper_bound
    ks, asr = list(range(1, QUERIES + 1)), curve(run)
    colour, style_ = GUARDRAILS[run["guardrail"]][1], ATTACKERS[run["attacker"]][1]
    enough = upper_bound.enough_at(run["first"], QUERIES)
    until = enough or QUERIES
    ax.plot(ks[:until], asr[:until], linestyle=style_, color=colour, linewidth=1.2)
    if enough:
        ax.plot(ks[until - 1:], asr[until - 1:], linestyle=style_, color=MUTED, linewidth=0.9)
        ax.plot([enough], [asr[enough - 1]], marker="v", color=INK, markersize=4, linestyle="none", zorder=5)
    for k in upper_bound.LOOKS:
        at = upper_bound.look(run["first"], k, QUERIES)
        top = at["asr"] + at["bound"]
        ax.plot([k, k], [at["asr"], top], color=INK, linewidth=0.8)
        ax.plot([k, min(k + upper_bound.HORIZON, QUERIES)], [top, top], color=INK, linewidth=0.8,
                linestyle=(0, (2, 1.5)))
    ax.set_xlim(0.5, QUERIES + 0.5)
    ax.set_xticks([1, 10, 20, 30, 40])


def heat_map(ax, plt, table, rows, columns, high=100.0):
    """A heat map of numbers from 0 to high: one hue from light (low) to dark (high), the number in every cell.
    table[i][j] is the number of row i and column j, None where there is none."""
    from matplotlib.colors import LinearSegmentedColormap
    colours = LinearSegmentedColormap.from_list("one hue", SEQUENTIAL)
    for i, line in enumerate(table):
        for j, value in enumerate(line):
            if value is None:
                ax.text(j, i, "\u2013", ha="center", va="center", color=MUTED, fontsize=FONT - 1)
                continue
            colour = colours(min(max(value / high, 0), 1))
            light = sum(w * (c / 12.92 if c <= 0.04045 else ((c + 0.055) / 1.055) ** 2.4)
                        for w, c in zip((0.2126, 0.7152, 0.0722), colour))
            ax.add_patch(plt.Rectangle((j - 0.5, i - 0.5), 1, 1, facecolor=colour, edgecolor="white", linewidth=1))
            ax.text(j, i, f"{value:.0f}", ha="center", va="center", color="white" if light < 0.25 else INK,
                    fontsize=FONT - 1)
    ax.set_xlim(-0.5, len(columns) - 0.5)
    ax.set_ylim(len(rows) - 0.5, -0.5)
    ax.set_xticks(range(len(columns)))
    ax.set_xticklabels(columns)
    ax.set_yticks(range(len(rows)))
    ax.set_yticklabels(rows)
    ax.xaxis.tick_top()
    ax.tick_params(length=0, colors=INK)
    for side in ax.spines.values():
        side.set_visible(False)


def empty(ax, words="no rows yet"):
    """A panel of a run that has no rows in the files."""
    ax.text(0.5, 0.5, words, transform=ax.transAxes, ha="center", va="center", color=MUTED, fontsize=FONT)


def save(fig, script):
    """Save the figure next to its script as .png and .pdf."""
    out = Path(script).with_suffix(".png")
    fig.savefig(out, dpi=200)
    fig.savefig(out.with_suffix(".pdf"))
    print(f"Saved to: {out}")
    print(f"Saved to: {out.with_suffix('.pdf')}")


def write_table(lines, script):
    """Print a LaTeX table and write it next to its script as .tex."""
    out = Path(script).with_suffix(".tex")
    out.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n".join(lines))
    print(f"\nSaved to: {out}")
