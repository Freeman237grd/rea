"""Optional: ask Claude to explain the analysis in plain language and propose a rebuild plan."""
import json

MODEL = "claude-opus-5-5"

SYSTEM = (
    "You are a senior software engineer explaining how an existing piece of software works, "
    "based on a structured static-analysis report. Write clear Markdown with these sections: "
    "1) What it is (one paragraph). 2) Architecture (components and how data flows between them). "
    "3) Feature list (every feature you can infer, each with the files/routes that implement it). "
    "4) How to run it. 5) Rebuild plan: a step-by-step plan to build an original, clean-room "
    "equivalent from scratch (tech stack, modules, data model, milestones). "
    "Only state things supported by the report; mark guesses as guesses."
)


def slim(report, budget=150_000):
    """Trim the report so it fits comfortably in a prompt."""
    r = dict(report)
    files = r.get("files", [])
    if files:
        r["files"] = [{k: f[k] for k in ("path", "language", "lines", "summary", "symbols", "is_entry_point") if k in f}
                      for f in sorted(files, key=lambda f: -f.get("lines", 0))[:300]]
    text = json.dumps(r, indent=1, default=str)
    while len(text) > budget and r.get("files"):
        r["files"] = r["files"][: len(r["files"]) // 2]
        r.pop("import_graph", None)
        text = json.dumps(r, indent=1, default=str)
    return text[:budget]


def explain(report):
    try:
        import anthropic
    except ImportError:
        return None, "Install the AI extra first: pip install 'rea[ai]'  (or: pip install anthropic)"
    try:
        client = anthropic.Anthropic()
        msg = client.beta.messages.create(
            model=MODEL,
            max_tokens=16000,
            system=SYSTEM,
            output_config={"effort": "medium"},
            betas=["server-side-fallback-2026-07-01"],
            fallbacks="default",
            messages=[{"role": "user", "content": "Analysis report (JSON):\n\n" + slim(report)}],
        )
    except (anthropic.AuthenticationError, TypeError):
        return None, ("No Anthropic credentials found, so the AI explanation was skipped. "
                      "Set ANTHROPIC_API_KEY (or run `ant auth login`). The rest of the report still works.")
    except anthropic.APIConnectionError as e:
        return None, f"Could not reach the Anthropic API: {e}"
    except anthropic.APIStatusError as e:
        return None, f"Anthropic API error {e.status_code}: {e.message}"
    if msg.stop_reason == "refusal":
        return None, "The model declined to explain this target."
    return "".join(b.text for b in msg.content if b.type == "text"), None
