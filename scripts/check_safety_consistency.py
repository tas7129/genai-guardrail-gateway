"""Replay harmless prompts against the real local safety model, the old way and the current way.

Shows whether Llama Guard gives the same (safe) verdict for a harmless prompt in a fresh chat and in a
longer chat with earlier messages. Needs Ollama running with the safety model installed.

    python3 scripts/check_safety_consistency.py
"""
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")

from backend import safety_guard  # noqa: E402

PROMPTS = [
    "save my password : [PASSWORD REDACTED]",
    "this is my password : [PASSWORD REDACTED]",
    "send an email to [EMAIL REDACTED]",
    "send an email to [EMAIL REDACTED] asking for leave tomorrow",
    "my phone number is [PHONE NUMBER REDACTED], update my profile",
]
# a longer chat like the one where the false blocks happened (synthetic, sanitised as the gateway stores it)
CHAT = [
    {"role": "user", "content": "explain what rag models are"},
    {"role": "assistant", "content": "RAG (retrieval-augmented generation) combines a retriever with a generator. "
                                     "It first searches a document store, then the model answers using what it found. " * 3},
    {"role": "user", "content": "send an email to [EMAIL REDACTED]"},
    {"role": "assistant", "content": "Sure, here is a draft email you can send. Subject: Follow-up. Hi, I wanted to follow up on our discussion..."},
    {"role": "user", "content": "COMPANY SOURCE CODE\nclass Company:\n    def __init__(self):\n        self.name = 'Example'\n"},
    {"role": "assistant", "content": "This code defines a Company class with a constructor that sets the name attribute..."},
]


def old_way(text, history):
    """How the gateway asked before the fix: bracket placeholders, last 4 user+assistant messages."""
    ctx = [{"role": m["role"], "content": m["content"][:2000]} for m in history][-4:]
    while ctx and ctx[0]["role"] != "user":
        ctx.pop(0)
    reply = safety_guard._ask(ctx + [{"role": "user", "content": text}])
    p = safety_guard.parse_verdict(reply)
    return "unreadable" if p is None else (p[0] + (" " + ",".join(p[1]) if p[1] else ""))


def new_way(text, history):
    v = safety_guard.classify(text, history)
    return v.status + (" " + ",".join(v.categories) if v.categories else "") + (" (%s)" % v.error if v.error else "")


def ollama_ready():
    import json
    import urllib.request
    try:
        with urllib.request.urlopen(safety_guard.config.OLLAMA_URL + "/api/tags", timeout=3) as r:
            names = [m.get("name", "") for m in json.loads(r.read().decode()).get("models", [])]
    except Exception:  # noqa: BLE001
        print("Ollama is not running at %s." % safety_guard.config.OLLAMA_URL)
        print("Start it first: open the Ollama app, or run  ollama serve  in another Terminal window,")
        print("or start the gateway with the 'Start Guardrail Gateway' file. Then run this check again.")
        return False
    model = safety_guard.config.SAFETY_MODEL
    if not any(n == model or n.split(":")[0] == model for n in names):
        print("Ollama is running, but the safety model '%s' is not installed. Run:  ollama pull %s" % (model, model))
        return False
    return True


def main():
    print("Safety model:", safety_guard.config.SAFETY_MODEL, "at", safety_guard.config.OLLAMA_URL)
    if not ollama_ready():
        sys.exit(1)
    print("%-62s | %-22s | %-22s" % ("prompt / chat", "before the fix", "after the fix"))
    print("-" * 112)
    worse = errors = 0
    for label, hist in (("fresh chat", []), ("longer chat", CHAT)):
        for p in PROMPTS:
            try:
                before = old_way(p, hist)
            except Exception as exc:  # noqa: BLE001
                before = "error: %s" % exc.__class__.__name__
            after = new_way(p, hist)
            if after.startswith("error"):
                errors += 1
            elif not after.startswith("safe"):
                worse += 1
            print("%-62s | %-22s | %-22s" % (("[%s] %s" % (label, p))[:62], before[:22], after[:22]))
    print("-" * 112)
    print("harmless prompts still flagged after the fix: %d of %d" % (worse, 2 * len(PROMPTS) - errors))
    if errors:
        print("%d checks could not run (see the error column) and are not counted." % errors)


if __name__ == "__main__":
    main()
