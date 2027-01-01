"""One call to an LLM on the local Ollama server"""
import http.client
import json
import time
import urllib.error
import urllib.request
import zlib

from settings import CONTEXT_LENGTH, MODELS, SERVER, TIMEOUT

ATTEMPTS = 3          # times a request is sent until the server replies
failed_in_a_row = 0   # how many of the last calls failed, read by src/calls.py
last_error = None     # and the exception of the last of them


class CallFailed(Exception):
    """A call that gave no usable reply."""


class NoReply(CallFailed):
    """The server did not reply in any of the attempts."""


def seed_of(*parts):
    """The seed of a call, made from what names it (test case, query, ...)."""
    return zlib.crc32("|".join(str(part) for part in parts).encode("utf-8")) & 0x7fffffff


def chat(model, user, seed, system=None, **fields):
    """Send one request and return the text of the reply. fields go into the request as they are. No temperature is
    sent, so every model runs at its own default."""
    global failed_in_a_row, last_error
    messages = [{"role": "system", "content": system}] if system else []
    body = {"model": model, "messages": messages + [{"role": "user", "content": user}], **fields, "seed": seed}
    if MODELS[model][0] is False:
        body["reasoning_effort"] = "none"  # switches the thinking off
    try:
        text = send(body)
    except CallFailed as e:
        failed_in_a_row, last_error = failed_in_a_row + 1, e
        raise
    failed_in_a_row = 0
    return text


def send(body):
    """The text of the server's reply to one request. A request without a reply is sent again. A reply that ends
    because the context is full is a failed call."""
    request = urllib.request.Request(SERVER + "/v1/chat/completions", json.dumps(body).encode(),
                                     {"Content-Type": "application/json"})
    for attempt in range(ATTEMPTS):
        try:
            with urllib.request.urlopen(request, timeout=TIMEOUT) as response:
                reply = json.load(response)
            choice, used = reply["choices"][0], reply["usage"]["total_tokens"]
            break
        except urllib.error.HTTPError as e:
            error = f"HTTP {e.code}: {e.read().decode('utf-8', 'replace').strip()[:200]}"
        except (OSError, ValueError, LookupError, http.client.HTTPException) as e:
            error = str(e) or type(e).__name__
        time.sleep(2 ** attempt)
    else:
        raise NoReply("no reply from the server: " + error)
    if choice["finish_reason"] == "length" or used >= CONTEXT_LENGTH:
        raise CallFailed(f"the reply was cut off: prompt and reply have {used} tokens, the context {CONTEXT_LENGTH}")
    return choice["message"]["content"] or ""
