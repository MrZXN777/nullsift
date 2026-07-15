<p align="center">
  <img src="docs/logo.svg" alt="Nullsift" width="120" />
</p>

<h1 align="center">Nullsift</h1>

<p align="center"><b><i>Sift the secrets out of your code before they leak.</i></b></p>

<p align="center">
  <img src="https://img.shields.io/badge/python-3.8%2B-3776AB" alt="Python 3.8+" />
  <img src="https://img.shields.io/badge/license-MIT-00e5ff" alt="MIT" />
  <img src="https://img.shields.io/badge/tests-10%20passing-39ff14" alt="tests" />
  <img src="https://img.shields.io/badge/dependencies-zero-8a2be2" alt="zero deps" />
</p>

---

**Nullsift** is a fast, dependency-free command-line scanner that finds hard-coded
secrets — API keys, tokens, private keys, high-entropy credentials — in your code
before they end up in a public commit. It combines curated, high-signal regex
rules with a Shannon-entropy check so it catches real secrets without drowning
you in false positives. Everything runs locally; nothing is uploaded.

## ✨ Features

- **Curated detectors** for AWS, GitHub, Google, Stripe, Slack, Telegram, JWTs and private keys
- **Entropy-aware** generic detection so novel secrets still get caught, low-entropy junk doesn't
- **Redaction by default** — secrets are masked in output so your logs stay safe
- **JSON output** for CI pipelines, plus a clean colored terminal report
- **Sensible excludes** (`.git`, `node_modules`, build dirs, binaries) and custom globs
- **Exit code `1`** when secrets are found — drop it straight into a pre-commit hook or CI
- **Zero dependencies**, pure standard library, Python 3.8+

## 🚀 Install

```bash
git clone https://github.com/MrZXN777/nullsift.git
cd nullsift
pip install -e .
```

## 🧭 Usage

```bash
# scan the current project
nullsift .

# scan one file, machine-readable
nullsift --json path/to/config.py

# tune the entropy threshold and add excludes
nullsift . --min-entropy 4.0 --exclude "*/fixtures/*"
```

Example output:

```
CRITICAL  config.py:12  AWS Access Key ID              →  AKIA…LE
CRITICAL  config.py:13  GitHub Personal Access Token   →  ghp_…aa
  MEDIUM  config.py:20  High-entropy secret assignment →  aZ3k…Wq

nullsift: 3 potential secret(s) found (2 critical).
```

### As a pre-commit guard

```bash
# .git/hooks/pre-commit
nullsift . -q || { echo "Secrets detected — commit blocked."; exit 1; }
```

## 🛠️ How it works

Each file is read, binary-sniffed and skipped if non-text, then scanned line by
line against the rules in [`nullsift/rules.py`](nullsift/rules.py). The generic
`password/token/api_key = "…"` rule additionally requires the value to pass a
Shannon-entropy test (`nullsift/entropy.py`), which is what keeps false positives
low. Findings are de-duplicated, severity-sorted and redacted before display.

## 🧪 Tests

```bash
python -m unittest discover -s tests -v
```

## 📄 License

[MIT](LICENSE) © 2026 MrZXN777
