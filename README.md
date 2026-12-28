# cvss-calculator

[![CI](https://github.com/1B05H1N/cvss-calculator/actions/workflows/ci.yml/badge.svg)](https://github.com/1B05H1N/cvss-calculator/actions/workflows/ci.yml)

CVSS v3.1 base score calculator. Parses a vector string and computes the Base
score and qualitative severity per the FIRST.org specification - including the
exact v3.1 Roundup behavior. Pure Python standard library, no dependencies.

> **Goal:** a dependency-free, correct CVSS base scorer you can drop into a
> triage pipeline and trust against the published examples.

> **Base score only:** This tool does **not** calculate CVSS Temporal or
> Environmental scores. Do not treat its result as a complete, context-adjusted
> vulnerability severity score.

## What it does

- Parses CVSS v3.1 vectors (with or without the `CVSS:3.1/` prefix)
- Computes Impact, Exploitability, and Base score with scope handling
- Applies the specification's Roundup (round up to one decimal)
- Returns the qualitative rating (None / Low / Medium / High / Critical)
- Accepts multiple vectors at once

Verified against published examples, e.g. `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` = 9.8
(Critical) and the scope-changed variant = 10.0.

## Files

- `cvss.py` - CLI and scoring engine
- `test_cvss.py` - unit tests (known-vector regression)

## Usage

```bash
python3 cvss.py "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
python3 cvss.py "AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:N" "AV:L/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H"
```

Output: `score  severity  vector`, plus a reminder that Temporal and
Environmental metrics are not calculated.

## Test

```bash
python3 -m unittest -v
```

## Reference

- FIRST.org, CVSS v3.1 Specification: https://www.first.org/cvss/v3.1/specification-document

## Disclaimer

This repository reflects personal study and practice. It implements only the
Base metric group (no Temporal/Environmental). Provided as-is; validate against
your own context.

## License

MIT. See [LICENSE](LICENSE).
