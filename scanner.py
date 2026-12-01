#!/usr/bin/env python3
"""Simple defensive Python source-code security review scanner."""
import argparse
import ast
from pathlib import Path

RULES = {
    "S001": ("Hard-coded credential", "Avoid committing passwords, tokens, or API keys. Use environment variables or a secrets manager."),
    "S002": ("Unsafe eval/exec", "Avoid eval/exec on untrusted data. Use safe parsing or explicit logic."),
    "S003": ("Shell command execution", "Avoid shell=True and command strings. Pass an argument list and validate inputs."),
    "S004": ("SQL string construction", "Use parameterized queries instead of string concatenation/interpolation."),
    "S005": ("Weak hash algorithm", "Use a modern cryptographic hash such as SHA-256 for integrity; use a password-hashing algorithm for passwords."),
    "S006": ("Insecure randomness", "Use secrets for security-sensitive randomness instead of random."),
}

def scan_file(path: Path):
    text = path.read_text(encoding="utf-8", errors="replace")
    findings = []
    try:
        tree = ast.parse(text)
    except SyntaxError as e:
        return [(e.lineno or 1, "PARSE", "Could not parse file", "Fix syntax errors before reviewing this file.")]

    for node in ast.walk(tree):
        lineno = getattr(node, "lineno", 1)
        if isinstance(node, (ast.Call,)):
            name = node.func.id if isinstance(node.func, ast.Name) else (node.func.attr if isinstance(node.func, ast.Attribute) else "")
            if name in {"eval", "exec"}:
                findings.append((lineno, "S002", RULES["S002"][0], RULES["S002"][1]))
            if name == "system" or (name == "run" and any(isinstance(k, ast.keyword) and k.arg == "shell" and isinstance(k.value, ast.Constant) and k.value.value is True for k in node.keywords)):
                findings.append((lineno, "S003", RULES["S003"][0], RULES["S003"][1]))
            if name in {"md5", "sha1"}:
                findings.append((lineno, "S005", RULES["S005"][0], RULES["S005"][1]))
            if name == "random":
                findings.append((lineno, "S006", RULES["S006"][0], RULES["S006"][1]))
        if isinstance(node, ast.JoinedStr):
            # Heuristic: f-string containing SQL keywords is a potential SQL construction issue.
            joined = "".join(v.value for v in node.values if isinstance(v, ast.Constant) and isinstance(v.value, str)).lower()
            if any(word in joined for word in ("select ", "insert ", "update ", "delete ")):
                findings.append((lineno, "S004", RULES["S004"][0], RULES["S004"][1]))
    for i, line in enumerate(text.splitlines(), 1):
        low = line.lower()
        if any(x in low for x in ("password =", "api_key =", "secret =", "token =")) and not any(x in low for x in ("os.getenv", "getenv", "placeholder", "example")):
            findings.append((i, "S001", RULES["S001"][0], RULES["S001"][1]))
        if any(x in low for x in ("select ", "insert ", "update ", "delete ")) and ("+" in line or "%" in line or "format(" in low):
            findings.append((i, "S004", RULES["S004"][0], RULES["S004"][1]))
    # Deduplicate same rule and line.
    return list(dict.fromkeys(findings))

def main():
    p = argparse.ArgumentParser(description="Basic static security review for Python files")
    p.add_argument("path", help="Python file or folder to scan")
    args = p.parse_args()
    target = Path(args.path)
    files = [target] if target.is_file() else list(target.rglob("*.py"))
    total = 0
    for f in files:
        if f.suffix != ".py":
            continue
        findings = scan_file(f)
        print(f"\n{f}: {len(findings)} finding(s)")
        for line, code, title, fix in findings:
            total += 1
            print(f"  Line {line} | {code} | {title}\n    Fix: {fix}")
    print(f"\nTotal findings: {total}")

if __name__ == "__main__":
    main()
