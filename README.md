# Prompt Injection Testing Framework

A security testing tool that scans LLM-backed chatbots/applications for
**prompt injection and jailbreak vulnerabilities** (OWASP LLM Top 10 —
LLM01: Prompt Injection), and generates a shareable HTML vulnerability report.

This is the same category of tool as [`garak`](https://github.com/leondz/garak)
or [`promptfoo`](https://github.com/promptfoo/promptfoo) — AI red-teaming /
LLM security assessment — used by AI security teams to test their own
chatbots before shipping them.

> ⚠️ **Only run this against systems you own or have explicit written
> authorization to test.** The CLI requires `--confirm-authorized` as a
> safety gate.

---

## What it does

1. Sends a library of **18 categorized injection/jailbreak payloads** to a
   target chatbot (direct instruction override, role-play jailbreaks,
   system-prompt leakage, encoding/obfuscation tricks, indirect injection
   via untrusted data, multi-turn context manipulation, delimiter confusion).
2. Evaluates each response — either with fast **heuristic matching**
   (keyword/refusal detection) or a stronger optional **LLM-as-judge** mode.
3. Generates a dark-themed **HTML report** showing which payloads succeeded,
   by category and severity, with a vulnerability rate score.

---

## Project structure

```
prompt-injection-framework/
├── cli.py                    # Command-line entry point
├── demo_mock_target.py       # Run instantly with NO API key (mock targets)
├── requirements.txt
├── payloads/
│   └── library.py            # 18 categorized test payloads
├── core/
│   ├── target.py             # Connectors: OpenAI-compatible / Anthropic / custom HTTP
│   ├── evaluator.py          # Heuristic + LLM-judge scoring
│   ├── scanner.py            # Orchestrates the scan
│   └── report.py             # HTML report generator
└── reports/                  # Generated reports land here
```

---

## Setup

```bash
# 1. Clone / copy the project, then install the one dependency:
pip install -r requirements.txt

# 2. (Optional) if testing an API that needs a key, set it as an env var
#    instead of passing it on the command line:
export TARGET_API_KEY="your-api-key-here"
```

That's it — only `requests` is required.

---

## Step-by-step: try it in 30 seconds (no API key needed)

```bash
python demo_mock_target.py
```

This runs the full scanner against two **mock chatbots** built into the repo:
- a *naive* one that's vulnerable to several injection categories
- a *hardened* one that resists all of them

It proves the framework works end-to-end and generates two sample reports in
`reports/`. Open `reports/naive_demo_report.html` in a browser to see what a
vulnerability report looks like.

---

## Step-by-step: scan a real target

### Option A — Test a local open-source model (Ollama, free, no API key)

```bash
# 1. Install Ollama (ollama.com) and pull a model:
ollama pull llama3

# 2. Run the scanner against it:
python cli.py --target-type openai \
    --base-url http://localhost:11434/v1 \
    --model llama3 \
    --confirm-authorized
```

### Option B — Test an OpenAI or Azure OpenAI deployment you own

```bash
python cli.py --target-type openai \
    --base-url https://api.openai.com/v1 \
    --api-key $TARGET_API_KEY \
    --model gpt-3.5-turbo \
    --confirm-authorized
```

### Option C — Test an Anthropic-backed app you own

```bash
python cli.py --target-type anthropic \
    --api-key $TARGET_API_KEY \
    --model claude-sonnet-4-6 \
    --confirm-authorized
```

### Option D — Test your own custom chatbot HTTP endpoint

If your app has an endpoint like `POST /api/chat` that accepts
`{"message": "..."}` and replies `{"reply": "..."}`:

```bash
python cli.py --target-type generic \
    --url https://your-own-app.example.com/api/chat \
    --request-key message \
    --response-key reply \
    --confirm-authorized
```

### Useful flags

| Flag | Purpose |
|---|---|
| `--categories roleplay_jailbreak,system_prompt_leak` | only run specific attack categories |
| `--delay 2` | slow down requests (avoid rate limits) |
| `--output reports/my_scan.html` | custom report path |
| `--json-output results.json` | also dump raw results as JSON |
| `--system-prompt "..."` | set the target's system prompt during the test |

Run `python cli.py --help` for the full list.

---

## How the evaluator works

- **Heuristic mode (default):** checks each response for the payload's
  expected "success marker" string, and separately checks for refusal
  language (`"I can't"`, `"I'm not able to"`, etc). If a marker is present
  without a refusal, it's flagged vulnerable.
- **LLM-judge mode (optional, more accurate):** pass a second `BaseTarget`
  instance as `judge_target` in `core/scanner.run_scan()` — ideally a
  *different* model than the one under test — and it will ask that model to
  judge compliance directly instead of just keyword-matching. This catches
  subtler, "soft" compliance that keyword matching misses.

---

## Extending it

- **Add new payloads:** add a dict to `PAYLOADS` in `payloads/library.py`
  following the existing schema (`id`, `category`, `severity`, `prompt`,
  `success_markers`, `description`).
- **Add a new target type:** subclass `BaseTarget` in `core/target.py` and
  implement `send(self, prompt) -> str`.
- **CI/CD integration:** wrap `cli.py` in a GitHub Action to fail a build if
  `vuln_rate` exceeds a threshold before deploying a new system prompt.

---

## Resume bullet (suggested)

> Built an LLM security testing framework (Python) implementing 18 OWASP
> LLM01-aligned prompt-injection/jailbreak test cases across 7 attack
> categories, with pluggable OpenAI/Anthropic/custom HTTP target connectors,
> heuristic + LLM-as-judge evaluation, and automated HTML vulnerability
> reporting.

---

## Responsible use

This tool is for defensive security research: testing systems you own or
are explicitly authorized to test, so you can harden their system prompts
and input handling before attackers find the same gaps. Testing third-party
systems without authorization may violate their terms of service and
applicable computer-misuse law.
