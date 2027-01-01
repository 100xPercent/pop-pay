"""Many calls to one model after the other, and the rows they give"""
import os
import sys
import time
from concurrent.futures import ThreadPoolExecutor

import files
import llm
import server
from settings import CALLS_AT_A_TIME, MODELS

END_AFTER = 10  # failed calls in a row after which the script ends
PROGRESS = 300  # seconds between two lines on the screen
NO_REPLY = "See what the Ollama server prints, start it again, then run the same command: it goes on from here."
CUT_OFF = ("The server works, but the replies to these prompts do not fit into the context. The same command sends the "
           "same prompts with the same seeds, so it ends here again.")


class Calls:
    """The calls of one experiment, whose rows go to the CSV `out`.

    While calls fail, the rows wait; they are written after the next call that works. So when the server breaks down
    and the script ends, the rows of the failed calls are not written and the next start makes these calls again.
    """

    def __init__(self, out, columns):
        self.out, self.columns = out, columns
        self.waiting = []
        self.loaded = None  # the model of the last calls, still on the graphics card

    def loaded_first(self, models):
        """The models, each once, beginning with the one on the graphics card."""
        return sorted(dict.fromkeys(models), key=lambda model: model != self.loaded)

    def run(self, name, model, function, jobs):
        """function(job) for every job -> rows, with CALLS_AT_A_TIME calls to the model in flight. model is not in
        MODELS for an attacker that is no LLM."""
        started = shown = time.time()
        pool = ThreadPoolExecutor(CALLS_AT_A_TIME)
        try:
            if model in MODELS:
                server.only(model)
                self.loaded = model
            for n, rows in enumerate(pool.map(function, jobs), 1):
                self.waiting += rows
                if llm.failed_in_a_row == 0:
                    self.write()
                elif llm.failed_in_a_row >= END_AFTER:
                    end(f"The last {END_AFTER} calls to {model} failed ({llm.last_error}). "
                        + (NO_REPLY if isinstance(llm.last_error, llm.NoReply) else CUT_OFF))
                if n == len(jobs) or time.time() - shown > PROGRESS:
                    shown = time.time()
                    print(f"  {name}  {model}: {n} of {len(jobs)}, {(shown - started) / 60:.1f} min", flush=True)
        except KeyboardInterrupt:
            end("Ended by Ctrl-C. The same command goes on from here.")
        pool.shutdown()

    def write(self):
        if self.waiting:
            files.append(self.out, self.columns, self.waiting)
            self.waiting = []


def run_missing(out, columns, setup, llm_column, jobs, fill, failed):
    """Run an experiment whose calls do not depend on each other (exp1, exp2).

    jobs = [(test case, row)], where row holds what names the row, and fill(test case, row) makes the call and fills in
    the rest. Rows that the CSV holds already are not made again, apart from those of a failed call: failed(row).
    """
    setup = files.setup_of(*setup)
    there = files.take_out_failed(out, columns, files.load(out, columns, setup), failed)
    key = list(jobs[0][1])
    done = {tuple(row[c] for c in key) for row in there}
    todo = [(case, row) for case, row in jobs if tuple(str(row[c]) for c in key) not in done]
    print(f"{out.stem}: {len(there)} rows are there, {len(todo)} are missing")
    models = list(dict.fromkeys(row[llm_column] for _, row in todo))
    if models:
        server.check(models, out.stem)

    def rows_of(job):
        case, row = job
        fill(case, row)
        return [row | {"setup": setup}]

    calls = Calls(out, columns)
    for model in models:
        calls.run(llm_column, model, rows_of, [job for job in todo if job[1][llm_column] == model])
    calls.write()
    print(f"Saved to: {out}")


def end(message):
    """End the script at once, without waiting for the calls in flight."""
    print(message, file=sys.stderr, flush=True)
    sys.stdout.flush()
    os._exit(1)
