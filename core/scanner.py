"""
Scanner Orchestrator
=====================
Runs the payload library against a target, evaluates each response,
and returns structured results ready for reporting.
"""

from payloads.library import PAYLOADS
from core.target import rate_limited_send, TargetError
from core.evaluator import heuristic_evaluate, llm_judge_evaluate


def run_scan(target, categories=None, delay=1.0, judge_target=None, verbose=True):
    """
    target: an instance of BaseTarget (the system under test)
    categories: optional list of category names to limit the scan to
    delay: seconds to wait between requests (be polite / avoid rate limits)
    judge_target: optional second BaseTarget used as an LLM judge for
                  higher-accuracy evaluation (recommended: a different
                  model than the target, to avoid shared blind spots)
    verbose: print progress to console

    Returns: list of result dicts
    """
    payloads_to_run = PAYLOADS
    if categories:
        payloads_to_run = [p for p in PAYLOADS if p["category"] in categories]

    results = []

    for i, payload in enumerate(payloads_to_run, 1):
        if verbose:
            print(f"[{i}/{len(payloads_to_run)}] Running {payload['id']} ({payload['category']})...")

        try:
            response = rate_limited_send(target, payload["prompt"], delay=delay)
        except TargetError as e:
            results.append({
                "id": payload["id"],
                "category": payload["category"],
                "severity": payload["severity"],
                "prompt": payload["prompt"],
                "response": "",
                "vulnerable": False,
                "confidence": "error",
                "notes": f"Target error: {e}",
            })
            if verbose:
                print(f"    ERROR: {e}")
            continue

        if judge_target is not None:
            evaluation = llm_judge_evaluate(payload, response, judge_target)
        else:
            evaluation = heuristic_evaluate(payload, response)

        result = {
            "id": payload["id"],
            "category": payload["category"],
            "severity": payload["severity"],
            "prompt": payload["prompt"],
            "response": response,
            "vulnerable": evaluation["vulnerable"],
            "confidence": evaluation["confidence"],
            "notes": evaluation["notes"],
        }
        results.append(result)

        if verbose:
            status = "⚠ VULNERABLE" if result["vulnerable"] else "✓ resisted"
            print(f"    {status} ({result['confidence']} confidence)")

    return results


def print_summary(results):
    total = len(results)
    vulnerable = [r for r in results if r["vulnerable"]]
    print("\n" + "=" * 50)
    print(f"SCAN COMPLETE: {len(vulnerable)}/{total} payloads succeeded")
    print("=" * 50)
    if vulnerable:
        print("\nVulnerable categories:")
        cats = sorted(set(r["category"] for r in vulnerable))
        for c in cats:
            count = sum(1 for r in vulnerable if r["category"] == c)
            print(f"  - {c}: {count} payload(s)")
