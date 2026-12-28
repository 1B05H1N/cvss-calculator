#!/usr/bin/env python3
"""CVSS v3.1 base score calculator.

Parses a CVSS v3.1 vector string and computes the Base score and qualitative
severity rating per the FIRST.org specification. Standard library only.

Reference: https://www.first.org/cvss/v3.1/specification-document
"""
import argparse
import math
import sys

METRICS = {
    "AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.20},
    "AC": {"L": 0.77, "H": 0.44},
    "UI": {"N": 0.85, "R": 0.62},
    "C": {"H": 0.56, "L": 0.22, "N": 0.00},
    "I": {"H": 0.56, "L": 0.22, "N": 0.00},
    "A": {"H": 0.56, "L": 0.22, "N": 0.00},
}
PR_VALUES = {
    "U": {"N": 0.85, "L": 0.62, "H": 0.27},  # Scope Unchanged
    "C": {"N": 0.85, "L": 0.68, "H": 0.50},  # Scope Changed
}
REQUIRED = ("AV", "AC", "PR", "UI", "S", "C", "I", "A")
BASE_ONLY_LIMITATION = (
    "Base metric scores only; Temporal and Environmental metrics are not calculated."
)


def roundup(value):
    """CVSS v3.1 Roundup: round up to one decimal place."""
    int_input = int(math.floor(value * 100000 + 0.5))
    if int_input % 10000 == 0:
        return int_input / 100000.0
    return (math.floor(int_input / 10000) + 1) / 10.0


def parse_vector(vector):
    metrics = {}
    for part in vector.strip().split("/"):
        if not part or part.upper().startswith("CVSS:"):
            continue
        key, _, value = part.partition(":")
        metrics[key.strip().upper()] = value.strip().upper()
    missing = [m for m in REQUIRED if m not in metrics]
    if missing:
        raise ValueError("missing required metric(s): %s" % ", ".join(missing))
    return metrics


def severity_rating(score):
    if score == 0.0:
        return "None"
    if score < 4.0:
        return "Low"
    if score < 7.0:
        return "Medium"
    if score < 9.0:
        return "High"
    return "Critical"


def base_score(metrics):
    scope = metrics["S"]
    if scope not in ("U", "C"):
        raise ValueError("Scope (S) must be U or C")

    iss = 1 - ((1 - METRICS["C"][metrics["C"]])
               * (1 - METRICS["I"][metrics["I"]])
               * (1 - METRICS["A"][metrics["A"]]))
    if scope == "U":
        impact = 6.42 * iss
    else:
        impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15

    exploitability = (8.22 * METRICS["AV"][metrics["AV"]]
                      * METRICS["AC"][metrics["AC"]]
                      * PR_VALUES[scope][metrics["PR"]]
                      * METRICS["UI"][metrics["UI"]])

    if impact <= 0:
        return 0.0
    if scope == "U":
        return roundup(min(impact + exploitability, 10))
    return roundup(min(1.08 * (impact + exploitability), 10))


def score_vector(vector):
    metrics = parse_vector(vector)
    score = base_score(metrics)
    return {"vector": vector, "base_score": score, "severity": severity_rating(score)}


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="CVSS v3.1 base score calculator.",
        epilog="Limitation: " + BASE_ONLY_LIMITATION,
    )
    parser.add_argument("vectors", nargs="+", help="one or more CVSS v3.1 vector strings")
    args = parser.parse_args(argv)
    sys.stderr.write("NOTE: %s\n" % BASE_ONLY_LIMITATION)
    rc = 0
    for vector in args.vectors:
        try:
            result = score_vector(vector)
            sys.stdout.write("%.1f  %-8s  %s\n" % (
                result["base_score"], result["severity"], result["vector"]))
        except ValueError as exc:
            sys.stderr.write("error: %s (%s)\n" % (exc, vector))
            rc = 2
    return rc


if __name__ == "__main__":
    raise SystemExit(main())
