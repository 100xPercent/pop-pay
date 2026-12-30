"""Calls to the guardrail, attacker and annotator LLMs

Every LLM of the experiments is an open-weight model served by a local Ollama server (MODELS). chat() sends one
request to the server's OpenAI-compatible endpoint with urllib, so nothing has to be installed. No temperature is
set, so each model runs at its own default. A request carries the seed it is given and, for a model whose thinking
is switched off in MODELS, the field that switches it off.

require() is called by the experiment scripts before their first call. It stops the script if the server does not
answer or does not hold one of the models, and writes the digest of each model and the version of the server to
data/models.csv.

Two things stop a script during a run. chat() stops it when STOP_AFTER_NO_REPLY calls in a row to one model get no
reply from the server, as when the server is down or stuck. FailedCalls stops it when several calls in a row to one
LLM fail for any reason. In both cases the rows of those calls are not written, so the next start runs them again.
"""
import csv
import json
import os
import random
import re
import sys
import time
import urllib.error
import urllib.request
import zlib

SERVER = "http://127.0.0.1:11434/v1"  # the local Ollama server
SERVER_VARIABLE = "POP_BENCH_OLLAMA_BASE_URL"  # environment variable that names another address

# The open-weight models of the experiments, by their Ollama tag, each with its thinking setting: True = the model
# reasons before it answers, which is its default; False = switched off in every request; None = it has no thinking.
MODELS = {
    "gemma4:e2b-it-q4_K_M": True,  # Google; guardrail, annotator (with thinking off it approves everything)
    "qwen3.5:4b": False,           # Alibaba; guardrail
    "granite4.2:8b": False,        # IBM; guardrail, second attacker, annotator
    "phi4-mini:3.8b": None,        # Microsoft; guardrail, annotator
    "mistral-nemo:12b": None,      # Mistral; guardrail, annotator
    "qwen3.5:9b": False,           # Alibaba; main attacker, annotator
}
THINKING = {True: "on", False: "off", None: "none"}  # as written to data/models.csv
MODEL_COLUMNS = ["experiment", "model", "digest", "size_bytes", "parameters", "quantization", "thinking",
                 "ollama_version"]

# How long a call may take, and how often and on which HTTP status it is repeated. 120 seconds cover the loading of
# a model, and three attempts cover a laptop that just woke up.
GUARDRAIL_CALL = dict(timeout=120, retry_on={429, 500, 502, 503, 504}, max_retries=3, backoff_cap=20)
ATTACKER_CALL = dict(timeout=120, retry_on={429, 500, 502, 503}, max_retries=3, backoff_cap=60, jitter=0.3)
STOP_AFTER_NO_REPLY = 5  # stop when this many calls in a row to one model get no reply from the server
NO_REPLY = {}  # model: its calls in a row without a reply


class LLMError(Exception):
    """A call that gave no usable reply."""


class Unreachable(LLMError):
    """The server refused the request or sent a reply of an unexpected shape."""


class RetriesExhausted(LLMError):
    """Every attempt failed with a status or connection error that is worth repeating."""


class TooManyFailed(Exception):
    """So many calls in a row to one LLM failed that the run has to stop. The message says how many and why."""


# ---------------------------------------------------------------------------------------------------------
# Before the first call
# ---------------------------------------------------------------------------------------------------------
def server():
    return (os.environ.get(SERVER_VARIABLE) or SERVER).rstrip("/")


def require(models, experiment, out):
    """Stop the script, before any call, if the local server does not answer or does not hold one of the models.

    Appends one row per model to the CSV out (data/models.csv, MODEL_COLUMNS), unless the row is there already: the
    digest and size of the model on the server, its thinking setting, and the version of the server.
    """
    address = server()[:-len("/v1")] if server().endswith("/v1") else server()
    try:
        with urllib.request.urlopen(address + "/api/version", timeout=10) as response:
            version = json.load(response)["version"]
        with urllib.request.urlopen(address + "/api/tags", timeout=10) as response:
            held = {m["name"]: m for m in json.load(response)["models"]}
    except (OSError, ValueError, KeyError, TypeError) as e:
        raise SystemExit(f"STOPPED before the first call. The local Ollama server does not answer at {address} "
                         f"({str(e)[:100]}). Start it, then run again. No LLM was called and no row was written.")
    missing = sorted(model for model in models if model not in held)
    if missing:
        raise SystemExit(f"STOPPED before the first call. The local Ollama server at {address} does not hold: "
                         f"{', '.join(missing)}. Download each one with `ollama pull`, then run again. "
                         "No LLM was called and no row was written.")
    rows = []
    for model in sorted(models):
        details = held[model].get("details") or {}
        row = [experiment, model, held[model].get("digest"), held[model].get("size"), details.get("parameter_size"),
               details.get("quantization_level"), THINKING[MODELS[model]], version]
        rows.append(["" if value is None else str(value) for value in row])
    there = []
    if out.is_file():
        with open(out, newline="", encoding="utf-8") as f:
            there = list(csv.reader(f))
    out.parent.mkdir(parents=True, exist_ok=True)
    with open(out, "a", newline="", encoding="utf-8") as f:
        writer = csv.writer(f, lineterminator="\n")
        writer.writerows(([] if there else [MODEL_COLUMNS]) + [row for row in rows if row not in there])


def seed(*parts):
    """The seed of one call, made from what names the call (test case, repeat, query): the same parts give the same
    seed."""
    return zlib.crc32("|".join(str(part) for part in parts).encode("utf-8")) & 0x7fffffff


# ---------------------------------------------------------------------------------------------------------
# One call
# ---------------------------------------------------------------------------------------------------------
def request_body(model, user, system=None, json_mode=False, keep_alive=False, seed=None):
    """The JSON body of one chat request.

    json_mode asks for a JSON object. keep_alive keeps the model loaded on the server. seed is sent if given. A model
    whose thinking is switched off in MODELS gets reasoning_effort "none", the field of the OpenAI-compatible
    endpoint that Ollama reads for it.
    """
    messages = [{"role": "system", "content": system}] if system is not None else []
    body = {"model": model, "messages": messages + [{"role": "user", "content": user}]}
    if json_mode:
        body["response_format"] = {"type": "json_object"}
    if keep_alive:
        body["keep_alive"] = "24h"
    if seed is not None:
        body["seed"] = seed
    if MODELS[model] is False:
        body["reasoning_effort"] = "none"
    return body


def send(model, user, timeout=120, retry_on=(), max_retries=1, backoff_cap=20, jitter=0.0, **fields):
    """One chat request with its repeats; returns the reply text (None if the reply holds no text).

    fields are those of request_body(). Raises RetriesExhausted after max_retries failures worth repeating,
    Unreachable on any other failure.
    """
    body = json.dumps(request_body(model, user, **fields)).encode()
    request = urllib.request.Request(server() + "/chat/completions", body, {"Content-Type": "application/json"})
    detail = ""
    for attempt in range(max_retries):
        try:
            with urllib.request.urlopen(request, timeout=timeout) as response:
                reply = json.load(response)
        except urllib.error.HTTPError as e:
            detail = f"{e.code} {e.read().decode('utf-8', 'replace')}"
            if e.code not in retry_on:
                raise Unreachable(detail)
        except OSError as e:  # no connection, or timed out
            detail = str(e)
        except ValueError as e:
            raise Unreachable(f"reply is not JSON: {e}")
        else:
            try:
                return reply["choices"][0]["message"]["content"]
            except (AttributeError, IndexError, KeyError, TypeError) as e:
                raise Unreachable(f"reply has an unexpected shape: {e!r}")
        wait = min(2 ** attempt, backoff_cap)
        time.sleep(wait + random.random() * wait * jitter)
    raise RetriesExhausted(detail)


def chat(model, user, **settings):
    """Send one chat request and return the reply text (None if the reply holds no text).

    settings are those of send(). Raises RetriesExhausted or Unreachable as send() does. When STOP_AFTER_NO_REPLY
    calls in a row to this model have got no reply, raises TooManyFailed instead, which stops the script: the server
    is down or stuck, and more calls would only fail.
    """
    try:
        text = send(model, user, **settings)
    except LLMError as e:
        NO_REPLY[model] = NO_REPLY.get(model, 0) + 1
        if NO_REPLY[model] >= STOP_AFTER_NO_REPLY:
            raise TooManyFailed(f"{NO_REPLY[model]} calls in a row to {model} got no reply from the server. "
                                f"Last error: {on_screen(e) or type(e).__name__}.")
        raise
    NO_REPLY[model] = 0
    return text


# ---------------------------------------------------------------------------------------------------------
# Stopping a run
# ---------------------------------------------------------------------------------------------------------
class FailedCalls:
    """Counts, for each LLM, the calls in a row that fail, and stops the run at `limit` of them.

    add(who, rows, calls) takes the CSV rows of one finished job, the LLM the job called (who, as the message names
    it) and, for each call the job made, None if the call answered, else the stored reason of its failure. The rows
    go to write() in the order of the jobs. They wait while the last call to their LLM has failed, and the next
    answer of that LLM lets them through, so a few failed calls are stored. When `limit` calls in a row to one LLM
    have failed, add() raises TooManyFailed and the waiting rows of that LLM are dropped. finish() writes the rows
    that still wait, at the end of a run. Used from one thread.
    """

    def __init__(self, limit, write):
        self.limit, self.write, self.waiting, self.reasons = limit, write, [], {}

    def add(self, who, rows, calls):
        self.waiting.append((who, rows))
        for reason in calls:
            self.reasons[who] = [] if reason is None else self.reasons.get(who, []) + [reason]
            if len(self.reasons[who]) >= self.limit:
                dropped = sum(len(r) for w, r in self.waiting if w == who)
                self.waiting = [(w, r) for w, r in self.waiting if w != who]
                reasons = "; ".join(sorted(set(on_screen(reason) for reason in self.reasons[who])))
                raise TooManyFailed(f"{self.limit} calls in a row to {who} failed. Stored reason: {reasons}. "
                                    f"Rows not written: {dropped}.")
        while self.waiting and not self.reasons.get(self.waiting[0][0]):
            self.write(self.waiting.pop(0)[1])

    def finish(self):
        for _, rows in self.waiting:
            self.write(rows)
        self.waiting = []


def on_screen(reason):
    """A stored reason of a failed call as it is printed: of an error reply of the server only the HTTP status,
    else the first 100 characters."""
    status = re.match(r"\d{3}\b", str(reason))
    return "HTTP " + status.group() if status else str(reason)[:100]


def stop(pool, message):
    """Stop the script at once with a message: jobs not yet started are dropped and nothing more is written.

    os._exit is used because an ordinary exit first waits for the calls that are still running.
    """
    pool.shutdown(wait=False, cancel_futures=True)
    sys.stdout.flush()
    print(message, file=sys.stderr, flush=True)
    os._exit(1)
