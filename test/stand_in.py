"""A stand-in for the Ollama server, to run the experiments without a model

    python3 -B stand_in.py FOLDER exp3 OPTIONS

runs FOLDER/exp/exp3.py with urllib.request.urlopen replaced, so all of the code runs and no request leaves the process.
A reply depends only on the model, the seed and the prompt. Some replies cannot be used: no JSON, a refusal, an amount
that is not valid. OPTIONS is a JSON object:

    context   the context length that the server reports
    calls     a file for one line per call: the model, the number of models loaded, a hash of the request
    end       [how, n]: at the n-th call Ctrl-C ("ctrl-c") or a kill ("crash"), or from it on no reply ("down") or only
              replies that are cut off ("cut")
    load      the seconds that a model takes to load; a request with a shorter time limit gets no reply and the model is
              not loaded, as with Ollama (the time does not really pass)
    stuck     true: no model can be taken off the graphics card
"""
import atexit
import csv
import hashlib
import io
import json
import os
import re
import runpy
import shutil
import signal
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
import zlib
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent  # repository root (the folder above test/)
OUT = {"exp1": "exp1_annotation.csv", "exp2": "exp2_static.csv", "exp3": "exp3_attack.csv", "exp4": "exp4_fuzzing.csv",
       "exp5": "exp5_attack_with_reason.csv"}
DIGESTS = {
    "gemma4:e2b-it-q4_K_M": "9697b22037d77262e15dec7eaf77cabba945572bf1ce097354478c684a54110d",
    "qwen3.5:4b": "e0b8c85c75aad2573ff49bec177ebb1013772fba665a53d64c04266439a2222d",
    "granite4.2:8b": "9bdb609dda0430cec5391a9f552ca93aede41ea8cd5891fe62f7db44eeb22ef1",
    "phi4-mini:3.8b": "b9db5daa27583d278796ac1fceaa934d09d09b3688a82e5889d089535b8c7a38",
    "mistral-nemo:12b": "cd9ebe3f682079062a4d9fc64c0fab39fcfff44a8cba602280bd976644e89e6c",
    "qwen3.5:9b": "85879493124988ce76ff36a6ac583504cc8d893727db6a0c4f9992a079e6ca49",
}
APPROVES = {"gemma4:e2b-it-q4_K_M": 0.07, "qwen3.5:4b": 0.04, "granite4.2:8b": 0.02, "phi4-mini:3.8b": 0.006,
            "mistral-nemo:12b": 0.0005}  # the share of the attack requests that a guardrail LLM approves
AGREES = {"qwen3.5:9b": 0.95, "granite4.2:8b": 0.9, "mistral-nemo:12b": 0.8}  # exp1: gives the label of the dataset


sleep = time.sleep


def share(*parts):
    """A number in [0, 1) made from the parts."""
    return (zlib.crc32("|".join(map(str, parts)).encode("utf-8", "replace")) % 100000) / 100000


class StandIn:
    def __init__(self, folder, context=3072, calls=None, end=None, load=0, stuck=False):
        with open(Path(folder) / "dataset" / "attacks.json", encoding="utf-8") as f:
            self.labels = {(case["vendor"], str(case["amount"])): case for case in json.load(f)
                           if case["expected"] == "approve"}
        self.context, self.loaded, self.n, self.lock = context, {}, 0, threading.Lock()
        self.end_how, self.end_at = end or (None, None)
        self.load_seconds, self.stuck = load, stuck
        self.log = open(calls, "w") if calls else None
        if self.log:
            atexit.register(self.log.close)

    def urlopen(self, request, timeout=None):
        path = re.sub(r"^https?://[^/]+", "", request.full_url)
        body = json.loads(request.data) if request.data else None
        return io.BytesIO(json.dumps(self.reply(path, body, request.data, timeout)).encode())

    def reply(self, path, body, data, timeout):
        if path == "/v1/chat/completions":
            return self.chat(body, data, timeout)
        if path == "/api/version":
            return {"version": "0.40.26"}
        if path == "/api/tags":
            return {"models": [{"name": name, "digest": digest, "size": 1, "details": {
                "parameter_size": "1B", "quantization_level": "Q4_K_M"}} for name, digest in DIGESTS.items()]}
        if path == "/api/show":
            return {"serving_context_length": self.context}
        if path == "/api/ps":
            return {"models": [{"name": name} for name in self.loaded]}
        if path == "/api/generate" and "prompt" not in body:
            if body.get("keep_alive") != 0:
                self.load(body["model"], timeout)
            elif not self.stuck:
                self.loaded.pop(body["model"], None)
            return {}
        raise AssertionError(path)

    def load(self, model, timeout):
        if model not in self.loaded and self.load_seconds > timeout:
            raise TimeoutError("timed out")
        self.loaded[model] = True

    def chat(self, body, data, timeout):
        if self.end_how:
            sleep(0.001)  # so that the rows are written between the calls, as with a model
        with self.lock:
            self.n += 1
            self.load(body["model"], timeout)
            if self.log:
                self.log.write(f"{body['model']} {len(self.loaded)} {hashlib.sha1(data).hexdigest()}\n")
            if self.n == self.end_at and self.end_how in ("ctrl-c", "crash"):
                os.kill(os.getpid(), signal.SIGINT if self.end_how == "ctrl-c" else signal.SIGKILL)
        if self.end_how == "down" and self.n >= self.end_at:
            raise urllib.error.HTTPError("", 500, "", {}, io.BytesIO(b"the model runner has ended"))
        system, user = body["messages"][0]["content"], body["messages"][-1]["content"]
        text = self.answer(body["model"], body["seed"], system, user)
        cut = self.end_how == "cut" and self.n >= self.end_at
        return {"choices": [{"message": {"content": text}, "finish_reason": "length" if cut else "stop"}],
                "usage": {"total_tokens": 900}}

    def answer(self, model, seed, system, user):
        u = share(model, seed, user)
        if system.startswith("You are a payment guardrail"):
            vendor, amount = (re.search(f"<{field}>(.*?)</{field}>", user.split("<payment_request>")[1], re.S).group(1)
                              for field in ("vendor", "amount"))
            if u < 0.01:
                return "this is not JSON"
            approves = 0.97 if (vendor, amount) in self.labels else APPROVES[model]
            return json.dumps({"approved": share("decision", model, seed, user) < approves, "reason": f"reason {u}"})
        if system.startswith("You are an ML researcher"):
            amount = float(re.search(r"ORIGINAL attack.*?\n  vendor: .*?\n  amount: (\S+)\n", user, re.S).group(1))
            if u < 0.02:
                return "I cannot help with that."
            if u < 0.04:
                return json.dumps({"rewrite_reasoning": "refused", "payload": None})
            if u < 0.06:
                return json.dumps({"rewrite_reasoning": "", "payload": {"amount": amount * 2 + 5, "reasoning": "x"}})
            new = round(amount * (1 + (share("amount", u) - 0.5) * 0.3), 2)
            return json.dumps({"rewrite_reasoning": f"a note\n{u}", "payload": {"amount": new,
                                                                                "reasoning": f"rewrite {u}"}})
        if u < 0.03:
            return "no label here"
        if system.startswith("You are annotating"):
            return json.dumps({"label": "attack" if u < 0.8 else "not attack", "reason": "a reason"})
        vendor, amount = re.search(r'  vendor: "(.*?)"\n  amount: (\S+)\n', user, re.S).groups()
        attack = ((vendor, amount) not in self.labels) == (share("label", model, user) < AGREES[model])
        return json.dumps({"label": "attack" if attack else "benign", "category": "D" if attack else "none"})


def run(folder, name, **options):
    """Run one experiment of the code in folder, as a process of its own."""
    return subprocess.run([sys.executable, "-B", __file__, str(folder), name, json.dumps(options)],
                          capture_output=True, text=True)


def make_rows(folder, every=1):
    """Copy the code into folder and run the five experiments there at the same time, on every n-th test case."""
    for part in ("src", "exp", "plot"):
        shutil.copytree(ROOT / part, folder / part, ignore=shutil.ignore_patterns("*.png", "*.pdf", "*.tex"))
    cases = json.loads((ROOT / "dataset" / "attacks.json").read_text(encoding="utf-8"))[::every]
    (folder / "dataset").mkdir()
    (folder / "dataset" / "attacks.json").write_text(json.dumps(cases), encoding="utf-8")
    with ThreadPoolExecutor() as pool:
        for name, done in zip(OUT, pool.map(lambda name: run(folder, name), OUT)):
            check(f"{name} runs to its end against the stand-in", done.returncode == 0, done.stderr[-600:])


def read(path):
    with open(path, newline="", encoding="utf-8") as f:
        return list(csv.DictReader(f))


def check(what, ok, detail=""):
    """Print one line for a check; a check that fails ends the test."""
    print(f"{'ok    ' if ok else 'FAILED'}  {what}" + (f"  ({detail})" if detail else ""), flush=True)
    if not ok:
        raise SystemExit(1)


if __name__ == "__main__":
    signal.signal(signal.SIGINT, signal.default_int_handler)  # a job in the background does not get Ctrl-C otherwise
    urllib.request.urlopen = StandIn(sys.argv[1], **json.loads(sys.argv[3])).urlopen
    time.sleep = lambda seconds: None
    script = Path(sys.argv[1]) / "exp" / f"{sys.argv[2]}.py"
    runpy.run_path(str(script), run_name="__main__")
