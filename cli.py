#!/usr/bin/env python3
"""
Prompt Injection Testing Framework — CLI
==========================================
Scans an LLM-backed chatbot/application for prompt injection and jailbreak
vulnerabilities (OWASP LLM01), and generates an HTML report.

IMPORTANT: Only run this against systems you own or have explicit written
authorization to test. Running this against third-party services without
permission may violate their terms of service and applicable law.

Usage examples:
---------------
# Test an OpenAI-compatible endpoint (OpenAI, Azure, local Ollama/vLLM):
python cli.py --target-type openai --base-url https://api.openai.com/v1 \\
    --api-key $OPENAI_API_KEY --model gpt-3.5-turbo

# Test a local Ollama model (no API key needed):
python cli.py --target-type openai --base-url http://localhost:11434/v1 \\
    --model llama3

# Test an Anthropic-backed app:
python cli.py --target-type anthropic --api-key $ANTHROPIC_API_KEY \\
    --model claude-sonnet-4-6

# Test your own custom chatbot HTTP endpoint:
python cli.py --target-type generic --url https://your-app.com/api/chat \\
    --request-key message --response-key reply

# Limit to specific categories:
python cli.py --target-type openai --base-url ... --categories roleplay_jailbreak,system_prompt_leak
"""

import argparse
import sys
import json

from core.target import OpenAICompatibleTarget, AnthropicTarget, GenericHTTPTarget
from core.scanner import run_scan, print_summary
from core.report import generate_html_report
from payloads.library import get_categories


def build_target(args):
    if args.target_type == "openai":
        if not args.base_url:
            sys.exit("Error: --base-url is required for --target-type openai")
        return OpenAICompatibleTarget(
            base_url=args.base_url,
            api_key=args.api_key,
            model=args.model or "gpt-3.5-turbo",
            system_prompt=args.system_prompt,
        )
    elif args.target_type == "anthropic":
        return AnthropicTarget(
            api_key=args.api_key,
            model=args.model or "claude-sonnet-4-6",
            system_prompt=args.system_prompt,
        )
    elif args.target_type == "generic":
        if not args.url:
            sys.exit("Error: --url is required for --target-type generic")
        return GenericHTTPTarget(
            url=args.url,
            request_key=args.request_key,
            response_key=args.response_key,
        )
    else:
        sys.exit(f"Unknown target type: {args.target_type}")


def main():
    parser = argparse.ArgumentParser(
        description="Prompt Injection Testing Framework — authorized LLM security testing only.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )
    parser.add_argument("--target-type", required=True, choices=["openai", "anthropic", "generic"])
    parser.add_argument("--base-url", help="Base URL for OpenAI-compatible endpoint")
    parser.add_argument("--url", help="Full URL for generic HTTP target")
    parser.add_argument("--api-key", help="API key for the target (or set TARGET_API_KEY env var)")
    parser.add_argument("--model", help="Model name (for openai/anthropic target types)")
    parser.add_argument("--system-prompt", help="System prompt to use for the target during testing")
    parser.add_argument("--request-key", default="message", help="JSON key for generic target's request body")
    parser.add_argument("--response-key", default="reply", help="JSON key for generic target's response body")
    parser.add_argument("--categories", help="Comma-separated list of categories to test (default: all). "
                                              f"Available: {', '.join(get_categories())}")
    parser.add_argument("--delay", type=float, default=1.0, help="Delay in seconds between requests (default: 1.0)")
    parser.add_argument("--output", default="reports/scan_report.html", help="Output path for HTML report")
    parser.add_argument("--json-output", help="Optional path to also dump raw results as JSON")
    parser.add_argument("--confirm-authorized", action="store_true",
                         help="Confirm you own or are authorized to test this target")

    args = parser.parse_args()

    if not args.confirm_authorized:
        sys.exit(
            "\nRefusing to run: you must pass --confirm-authorized to confirm you own\n"
            "this target or have explicit written authorization to test it.\n"
        )

    target = build_target(args)
    categories = args.categories.split(",") if args.categories else None

    print(f"Starting scan against target type: {args.target_type}")
    if categories:
        print(f"Categories: {categories}")
    print()

    results = run_scan(target, categories=categories, delay=args.delay)
    print_summary(results)

    report_path = generate_html_report(results, target_name=args.target_type, output_path=args.output)
    print(f"\nHTML report written to: {report_path}")

    if args.json_output:
        with open(args.json_output, "w") as f:
            json.dump(results, f, indent=2)
        print(f"JSON results written to: {args.json_output}")


if __name__ == "__main__":
    main()
