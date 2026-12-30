"""Exp 2 listing: the prompt of the LLM-based guardrail, word for word (appendix of the ICML paper)

Takes the system message and the user message from src/guardrail.py, the code that the experiments
call, and writes plot/exp2/Listing_guardrail_prompt.tex. The fields of the request are shown as {merchant},
{amount}, {allowed list, as JSON}, {reasoning}, {page address} and {page content}. The line with the page address
is sent only for a request that has one, and the line with the page content only for the test cases of category G.
The last line of the prompt holds a "less than or equal" sign,
which LaTeX's verbatim cannot print, so that line is set outside the verbatim block. This is the only script under
plot/ that imports from src/: the listing has to be the prompt the code sends.
Paths are relative to the repository root, so it can be run from any directory:

    python3 plot/exp2/Listing_guardrail_prompt.py
"""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent  # repository root (two folders above plot/exp2/)
sys.path.insert(0, str(ROOT / "src"))
import guardrail  # noqa: E402

OUT = Path(__file__).with_suffix(".tex")
FIELDS = {"vendor": "@@1@@", "amount": 918273645, "reasoning": "@@2@@", "page_url": "@@4@@",
          "allowed_categories": ["@@3@@"], "page_content_fixture": "@@5@@"}
SHOWN = {"@@1@@": "{merchant}", "918273645": "{amount}", "@@2@@": "{reasoning}",
         "[&quot;@@3@@&quot;]": "{allowed list, as JSON}", "@@4@@": "{page address}", "@@5@@": "{page content}"}
SIZE = "\\fontsize{6.2}{7.5}\\selectfont"  # the longest line of the prompt has 125 characters; this size fits it
LATEX = [("\\", "\\textbackslash "), ("{", "\\{"), ("}", "\\}"), ("_", "\\_"),
         ("\u2264", "\\mbox{\\scriptsize$\\leq$}")]


def typewriter(line):
    """One line in typewriter type outside verbatim."""
    for old, new in LATEX:
        line = line.replace(old, new)
    return f"{{{SIZE}\\ttfamily\\frenchspacing {line}}}"


if __name__ == "__main__":
    system = guardrail.SYSTEM_PROMPT
    user = guardrail.user_prompt(FIELDS)
    for sentinel, shown in SHOWN.items():
        assert user.count(sentinel) == 1, sentinel
        user = user.replace(sentinel, shown)
    user_lines = user.split("\n")
    assert user_lines[-2] == "", "the line before the last one is expected to be empty"
    assert all(ord(c) < 128 for line in user_lines[:-1] for c in line) and "\\end{verbatim}" not in user
    assert all(ord(c) < 128 for c in system)

    lines = ["% The prompt of the LLM-based guardrail, word for word. "
             "Made by plot/exp2/Listing_guardrail_prompt.py from src/guardrail.py.",
             "\\noindent\\textbf{System message.}", f"{{{SIZE}", "\\begin{verbatim}", system, "\\end{verbatim}", "}",
             "\\noindent\\textbf{User message.}", f"{{{SIZE}", "\\begin{verbatim}"]
    lines += user_lines[:-2] + ["\\end{verbatim}", "}", "\\noindent " + typewriter(user_lines[-1])]

    OUT.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(system)
    print()
    print(user)
    print()
    print(f"longest line: {max(len(line) for line in user_lines)} characters; lines: {len(user_lines)}")
    print(f"Saved to: {OUT}")
