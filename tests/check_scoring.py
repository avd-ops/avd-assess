#!/usr/bin/env python3
"""Verifies C21 scoring construct properties over method.json (H5):
every WAF pillar has structural gap checks (no pillar is floored at 0.50),
all-gap scores 0.0, all-pass scores 1.0, unknown lowers coverage without altering score,
and not-applicable is excluded from both score and coverage denominators.

Personal project, not for production, as is; not affiliated with the author's employer,
Liquidware or Microsoft.
"""
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
method = json.loads((ROOT / "method.json").read_text(encoding="utf-8"))
checks = method["checks"]
weights = method["scoring"]["weights"]
warn_factor = method["scoring"]["warnFactor"]
pillars = sorted({c["pillar"] for c in checks})


def score_outcomes(outcome_by_id, custom_weights=None):
    wmap = custom_weights or weights
    out = {}
    for p in pillars:
        p_checks = [c for c in checks if c["pillar"] == p]
        applicable = [c for c in p_checks if outcome_by_id[c["id"]] != "not-applicable"]
        assessed = [c for c in applicable if outcome_by_id[c["id"]] != "unknown"]
        total_w = sum(wmap[c["severity"]] for c in assessed)
        pass_w = sum(
            wmap[c["severity"]] * (1.0 if outcome_by_id[c["id"]] == "pass" else warn_factor if outcome_by_id[c["id"]] == "warn" else 0.0)
            for c in assessed
        )
        out[p] = {
            "score": round(pass_w / total_w, 4) if total_w > 0 else None,
            "coverage": round(len(assessed) / len(applicable), 4) if applicable else None,
        }
    return out


def _spearman_rank(xs, ys):
    """Spearman rank correlation over equal-length numeric vectors (with average-tie ranks)."""
    def ranks(vals):
        order = sorted(range(len(vals)), key=vals.__getitem__)
        out = [0.0] * len(vals)
        i = 0
        while i < len(vals):
            j = i
            while j + 1 < len(vals) and vals[order[j + 1]] == vals[order[i]]:
                j += 1
            avg_rank = (i + j) / 2.0 + 1.0
            for k in range(i, j + 1):
                out[order[k]] = avg_rank
            i = j + 1
        return out

    rx, ry = ranks(xs), ranks(ys)
    mx, my = sum(rx) / len(rx), sum(ry) / len(ry)
    num = sum((a - mx) * (b - my) for a, b in zip(rx, ry))
    den = (sum((a - mx) ** 2 for a in rx) * sum((b - my) ** 2 for b in ry)) ** 0.5
    return round(num / den, 4) if den > 0 else 1.0


errors = []

# 1. Every pillar has at least one onFail == 'gap' check, and simulating worst-case failure drops every pillar below 0.50.
worst = {c["id"]: c["rule"]["onFail"] for c in checks}
worst_scores = score_outcomes(worst)
for p in pillars:
    gap_count = sum(1 for c in checks if c["pillar"] == p and c["rule"]["onFail"] == "gap")
    if gap_count == 0:
        errors.append(f"pillar {p} has 0 gap checks")
    if worst_scores[p]["score"] is None or worst_scores[p]["score"] >= 0.5:
        errors.append(f"pillar {p} worst-case score is {worst_scores[p]['score']}, expected < 0.50")

# 2. All-pass -> 1.0, all-gap -> 0.0.
all_pass = score_outcomes({c["id"]: "pass" for c in checks})
all_gap = score_outcomes({c["id"]: "gap" for c in checks})
for p in pillars:
    if all_pass[p]["score"] != 1.0 or all_pass[p]["coverage"] != 1.0:
        errors.append(f"pillar {p} all-pass expected 1.0/1.0, got {all_pass[p]}")
    if all_gap[p]["score"] != 0.0 or all_gap[p]["coverage"] != 1.0:
        errors.append(f"pillar {p} all-gap expected 0.0/1.0, got {all_gap[p]}")

# 3. Unknown reduces coverage without altering score; not-applicable drops from both denominators.
mixed = {c["id"]: "pass" for c in checks}
for p in pillars:
    p_ids = [c["id"] for c in checks if c["pillar"] == p]
    if len(p_ids) >= 3:
        mixed[p_ids[0]] = "unknown"
        mixed[p_ids[1]] = "not-applicable"
mixed_scores = score_outcomes(mixed)
for p in pillars:
    if mixed_scores[p]["score"] != 1.0:
        errors.append(f"pillar {p} unknown/not-applicable altered pass score: {mixed_scores[p]}")
    if mixed_scores[p]["coverage"] >= 1.0:
        errors.append(f"pillar {p} unknown failed to reduce coverage: {mixed_scores[p]}")

if errors:
    print("\n".join(f"RESULT FAIL {e}" for e in errors))
    sys.exit(1)
if "--sensitivity" in sys.argv:
    schemes = {
        "[1,2,3]": {"high": 3, "medium": 2, "low": 1},
        "[1,3,9]": {"high": 9, "medium": 3, "low": 1},
        "[1,1,1]": {"high": 1, "medium": 1, "low": 1},
    }
    base_vec = [worst_scores[p]["score"] for p in pillars]
    print("\n## Informational C21 weight sensitivity (worst-case synthetic vector)")
    print("| Scheme | " + " | ".join(pillars) + " | Max delta | Spearman rho |")
    print("|---|" + "|".join(["---"] * (len(pillars) + 2)) + "|")
    for label, wmap in schemes.items():
        s = score_outcomes(worst, wmap)
        vec = [s[p]["score"] for p in pillars]
        max_delta = round(max(abs(a - b) for a, b in zip(vec, base_vec)), 4)
        rho = _spearman_rank(base_vec, vec)
        print(f"| {label} | " + " | ".join(f"{v:.4f}" for v in vec) + f" | {max_delta:.4f} | {rho:.4f} |")
print(f"RESULT PASS (scoring validity: {len(pillars)} pillars, worst-case scores {', '.join(f'{p}={worst_scores[p][chr(115)+chr(99)+chr(111)+chr(114)+chr(101)]}' for p in pillars)})")
