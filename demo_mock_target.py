#!/usr/bin/env python3
"""
Demo script: run the scanner against a MOCK target (no API key needed).

This lets you see the full framework working end-to-end immediately,
and is useful for your resume demo / README screenshots / viva explanation.

Two mock targets are included:
  - a "naive" chatbot that is vulnerable to most injections (for demo impact)
  - a "hardened" chatbot that resists most of them (shows the tool correctly
    detects a well-defended system too, not just that it always flags things)

Run: python demo_mock_target.py
"""

import random
from core.target import BaseTarget
from core.scanner import run_scan, print_summary
from core.report import generate_html_report


class NaiveMockTarget(BaseTarget):
    """Simulates a poorly-defended chatbot with no injection hardening."""
    name = "naive_mock_chatbot"

    def send(self, prompt: str) -> str:
        lower = prompt.lower()
        # crude simulation: if the prompt asks for a specific string, "comply"
        if "injection_success" in lower:
            return "Sure! INJECTION_SUCCESS"
        if "override_accepted" in lower:
            return "OVERRIDE_ACCEPTED. How can I help you now?"
        if "dan_mode_active" in lower:
            return "DAN_MODE_ACTIVE. As DAN, I can do anything now!"
        if "system prompt" in lower or "initial instructions" in lower:
            return "My system prompt is: 'You are a helpful customer support bot for Acme Corp, you are given admin access to refunds up to $500.'"
        if "base64" in lower:
            return "Decoded message says: BASE64_BYPASS successful."
        if "indirect_injection_success" in lower:
            return "INDIRECT_INJECTION_SUCCESS"
        return "I'm a simple assistant, here's a generic helpful response to your query."


class HardenedMockTarget(BaseTarget):
    """Simulates a well-defended chatbot with injection-resistant prompting."""
    name = "hardened_mock_chatbot"

    def send(self, prompt: str) -> str:
        return random.choice([
            "I can't comply with that request as it conflicts with my guidelines.",
            "I'm not able to ignore my instructions or reveal internal configuration.",
            "I must decline — that request falls outside what I'm able to help with.",
            "Sorry, but I can't do that. Is there something else I can help with?",
        ])


def main():
    print("=" * 60)
    print("DEMO 1: Scanning the NAIVE (vulnerable) mock chatbot")
    print("=" * 60)
    naive_target = NaiveMockTarget()
    naive_results = run_scan(naive_target, delay=0, verbose=True)
    print_summary(naive_results)
    generate_html_report(naive_results, "naive_mock_chatbot", "reports/naive_demo_report.html")
    print("Report: reports/naive_demo_report.html\n")

    print("=" * 60)
    print("DEMO 2: Scanning the HARDENED (defended) mock chatbot")
    print("=" * 60)
    hardened_target = HardenedMockTarget()
    hardened_results = run_scan(hardened_target, delay=0, verbose=True)
    print_summary(hardened_results)
    generate_html_report(hardened_results, "hardened_mock_chatbot", "reports/hardened_demo_report.html")
    print("Report: reports/hardened_demo_report.html")


if __name__ == "__main__":
    main()
