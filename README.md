# Secure Coding Review – Python Static Scanner

A beginner-friendly defensive code review project that scans Python source files for common risky coding patterns and prints remediation guidance.

## Checks (heuristic)
- Hard-coded credential-like assignments (S001)
- `eval` / `exec` use (S002)
- Shell command execution patterns (S003)
- SQL string construction indicators (S004)
- MD5/SHA-1 usage (S005)
- `random` module usage (S006)

> This is a learning aid, not a complete security analyzer. Findings may be false positives or missed issues. Review code manually and test fixes.

## Requirements
Python 3.9+; no external dependencies.

## Run
```bash
python src/scanner.py samples
python src/scanner.py samples/insecure_sample.py
```

## Project structure
- `src/scanner.py`: scanner
- `samples/insecure_sample.py`: intentionally insecure example for testing
- `docs/REPORT_TEMPLATE.md`: report template

## Suggested GitHub repository
`CodeAlpha_SecureCodingReview`

## Git commands
```bash
git init
git add .
git commit -m "Add Python secure coding review scanner"
git branch -M main
git remote add origin https://github.com/YOUR-USERNAME/CodeAlpha_SecureCodingReview.git
git push -u origin main
```
Replace `YOUR-USERNAME` with your GitHub username. If `origin` already exists, use `git remote set-url origin URL`.
