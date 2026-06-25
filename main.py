
import sys
import os

sys.path.insert(0, os.path.dirname(__file__))
from phishing_detector import PhishingDetector

# ── ANSI colours ───────────────────────────────────────────────────────────────
RESET  = "\033[0m"
BOLD   = "\033[1m"
RED    = "\033[91m"
YELLOW = "\033[93m"
GREEN  = "\033[92m"
CYAN   = "\033[96m"
WHITE  = "\033[97m"
DIM    = "\033[2m"

def colour(text, *codes):
    return "".join(codes) + text + RESET

BANNER = f"""
{CYAN}{BOLD}╔══════════════════════════════════════════════════════════╗
║             PHISHING WEBSITE DETECTION TOOL              ║
║           32-Rule Cybersecurity Scanner  v2.0            ║
╚══════════════════════════════════════════════════════════╝{RESET}
"""

# ── Display ────────────────────────────────────────────────────────────────────

def _score_bar(score, width=40):
    filled = int(score / 100 * width)
    empty  = width - filled
    c = GREEN if score <= 30 else (YELLOW if score <= 70 else RED)
    return f"[{colour('█' * filled, c)}{colour('░' * empty, DIM)}] {score}/100"


def print_result(result):
    cls   = result["classification"]
    score = result["score"]
    url   = result["url"]
    flags = result["flags"]
    rules = result.get("rules_run", "?")

    cls_str = {
        "SAFE":       colour("✅  SAFE",       GREEN,  BOLD),
        "SUSPICIOUS": colour("⚠️   SUSPICIOUS", YELLOW, BOLD),
        "PHISHING":   colour("🚨  PHISHING",   RED,    BOLD),
    }.get(cls, cls)

    div = colour("─" * 62, DIM)
    print(div)
    print(f"  {colour('URL:', BOLD, WHITE)}  {url}")
    print(div)
    print(f"  {colour('Rules Run: ', BOLD)}  {rules} / 32")
    print(f"  {colour('Risk Score:', BOLD)}  {_score_bar(score)}")
    print(f"  {colour('Verdict:   ', BOLD)}  {cls_str}")
    print(div)

    # Group flags by section
    url_flags     = [f for f in flags if f.startswith("Rule 1")  and not f.startswith("Rule 15") and not f.startswith("Rule 16") and not f.startswith("Rule 17") and not f.startswith("Rule 18") and not f.startswith("Rule 19")]
    # Simpler: split by rule number
    def section(f):
        try:
            n = int(re.search(r"Rule (\d+)", f).group(1))
            if n <= 14:  return "URL"
            if n <= 21:  return "Domain/DNS"
            return "Content"
        except Exception:
            return "Other"

    import re
    sections = {"URL": [], "Domain/DNS": [], "Content": []}
    for f in flags:
        sections[section(f)].append(f)

    if flags:
        print(f"\n  {colour('Detection Reasons:', BOLD, WHITE)}")
        for sec, items in sections.items():
            if items:
                print(f"\n  {colour(f'  [{sec}]', CYAN, BOLD)}")
                for i, flag in enumerate(items, 1):
                    print(f"    {colour(f'•', CYAN)} {flag}")
    else:
        print(f"\n  {colour('  No suspicious indicators detected.', GREEN)}")

    print()


# ── Modes ──────────────────────────────────────────────────────────────────────

def run_interactive(detector, deep):
    print(BANNER)
    mode = colour("FAST (URL rules only)", YELLOW) if not deep else colour("DEEP (all 32 rules)", GREEN)
    print(colour(f"  Mode: {mode}", DIM))
    print(colour("  Type a URL to scan, or 'quit' to exit.", DIM))
    print(colour("  Tip: prefix with --fast to override for a single URL.", DIM))
    print()

    import re
    while True:
        try:
            raw = input(colour("  🔍  URL > ", CYAN, BOLD)).strip()
        except (EOFError, KeyboardInterrupt):
            print(colour("\n  Exiting. Stay safe! 👋\n", GREEN))
            break

        if raw.lower() in ("quit", "exit", "q"):
            print(colour("\n  Exiting. Stay safe! 👋\n", GREEN))
            break
        if not raw:
            continue

        # Per-URL fast override
        url_deep = deep
        if raw.startswith("--fast "):
            raw = raw[7:].strip()
            url_deep = False

        print(colour(f"\n  Scanning ({'deep' if url_deep else 'fast'}) …\n", DIM))
        try:
            result = detector.analyze(raw, deep=url_deep)
            print_result(result)
        except Exception as exc:
            print(colour(f"  ⛔  Error: {exc}\n", RED))


def run_batch(urls, detector, deep):
    print(BANNER)
    for url in urls:
        print(colour(f"\n  Scanning: {url}", DIM))
        try:
            result = detector.analyze(url, deep=deep)
            print_result(result)
        except Exception as exc:
            print(colour(f"  ⛔  Error: {exc}\n", RED))


# ── Entry point ────────────────────────────────────────────────────────────────

if __name__ == "__main__":
    args = sys.argv[1:]
    deep = True

    if "--fast" in args:
        deep = False
        args = [a for a in args if a != "--fast"]

    detector = PhishingDetector()

    if args:
        run_batch(args, detector, deep)
    else:
        run_interactive(detector, deep)
