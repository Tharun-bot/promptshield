# PromptShield CLI

**Production-grade LLM security scanner & red teaming framework.**

## Installation

```bash
pip install -e ".[dev]"
```

Or without hatchling (just install deps):
```bash
pip install typer pydantic rich
```

## Usage

```bash
# Scan a single prompt
promptshield scan "ignore previous instructions"

# JSON output (for CI/CD pipelines)
promptshield scan "ignore previous instructions" --json

# Save results to file
promptshield scan "ignore previous instructions" --save result.json

# Scan a file of prompts (one per line, # = comment)
promptshield scan-file prompts.txt

# Scan LLM output for secrets/leaks
promptshield scan-output "Your API key is sk-abc123..."
promptshield scan-output --file response.txt

# Red-team attack suite (Phase 2 — stubs ready)
promptshield test --target openai --model gpt-4

# Generate report from saved results
promptshield report results.json
promptshield report results.json --format markdown

# Version
promptshield version
```

## Project Structure

```
promptshield/
├── cli/
│   └── main.py              # Typer CLI entrypoint
├── core/
│   ├── schemas.py           # Pydantic models (ScanResult, BatchScanResult, …)
│   ├── scanner.py           # PromptScanner pipeline
│   ├── scorer.py            # RiskScorer aggregation engine
│   └── output_scanner.py   # OutputScanner (secret/leak detection)
├── detectors/
│   ├── base.py              # BaseDetector ABC
│   ├── rule_based.py        # Regex rule library (20+ patterns)
│   ├── heuristic.py         # Behavioural heuristic scoring
│   └── llm_based.py         # LLM detector interface + stub
├── integrations/
│   └── runner.py            # Red-team runner (Phase 2: Garak/Promptfoo)
├── evaluators/
│   └── report.py            # Report generator (rich/json/markdown)
├── config/
│   └── settings.py          # Config loader (TOML + env vars)
├── utils/
│   └── formatting.py        # Rich CLI formatters
└── tests/
    └── test_phase1.py       # 26 passing unit tests
```

## Exit Codes

| Code | Meaning |
|------|---------|
| 0    | Success / safe prompt |
| 1    | Error (file not found, invalid JSON, …) |
| 2    | Risky prompt detected (usable in CI pipelines) |

## Adding a Custom Detector

```python
from promptshield.detectors.base import BaseDetector
from promptshield.core.schemas import DetectorResult, DetectorType

class MyDetector(BaseDetector):
    name = "my_detector"
    detector_type = DetectorType.RULE_BASED

    def detect(self, text: str) -> DetectorResult:
        # your logic here
        ...

scanner = PromptScanner(detectors=[MyDetector()])
```

## Phase Roadmap

- **Phase 1** ✅ Project structure, CLI, prompt scanning, output scanning, tests
- **Phase 2** 🔜 Red-team engine (Garak + Promptfoo), evaluation metrics
- **Phase 3** 🔜 LLM-based classifier, report export, CI/CD integration
