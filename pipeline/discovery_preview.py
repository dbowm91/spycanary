"""Local-only discovery lead preview; existing receipt validation and disabled queue."""
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import sys

from behavior_compare import canonical, digest, require
from behavior_fixture import sha256
from discovery_compare import CHANNELS, ROLES, LIMIT, compare, decode
from public_audit import load_data, render_public
from build import e, token
from review_queue import build_job, compile_queue

ROOT = Path(__file__).resolve().parents[1]


def read_bounded(path):
    require(path.is_file() and not path.is_symlink(), "invalid receipt input")
    with path.open("rb") as f:
        return decode(f.read(LIMIT + 1))


def select(records, expected):
    pin = sha256(expected)
    result = [(row, raw) for row, raw in records.values() if hashlib.sha256(raw).hexdigest() == pin]
    require(len(result) == 1, "missing or ambiguous immutable record")
    return result[0]


def recommendation(comparison):
    if comparison["discovery_lead"] == "matching_scoped_changes":
        return "Review recommended", "Matching scoped changes warrant a closer review."
    syscall = comparison["channels"]["syscall"]
    if (syscall["status"] == "scoped_observations"
            and all(c.get("status") == "complete" for c in syscall["coverage"].values())
            and any(key.startswith("policy_deviation:") and count > 0 for key, count in syscall["delta"].items())):
        return "Review recommended", "New declared behavioral policy deviations warrant a closer review."
    if any(c["status"] != "scoped_observations" for c in comparison["channels"].values()):
        return "More evidence needed", "One or more comparison channels lack comparable coverage."
    return "No prioritized lead", "No scoped review trigger was observed."


def concise_counts(values, signed=False):
    items = list(sorted(values.items()))
    pieces = [f"{key}: {value:+d}" if signed else f"{key}: {value}" for key, value in items[:8]]
    if len(items) > 8:
        pieces.append(f"+{len(items) - 8} more in receipt")
    return "; ".join(pieces)


def render_panel(comparison, receipts, rows, disposition, reason, queue):
    links = []
    for name in CHANNELS:
        channel = comparison["channels"][name]
        values = channel["delta"]
        changes = "Not comparable" if values is None else concise_counts(values, signed=True) or "No count changes"
        observations = channel.get("observations", {}).get("candidate")
        if values is None and observations:
            changes += " · Candidate observations: " + concise_counts(observations)
        evidence = " · ".join(f'<a href="receipts/{digest(receipts[name][role])}.json">{e(role)} receipt</a>'
                              for role in ROLES if role in receipts.get(name, {}))
        links.append(f'<li><strong>{e(name.capitalize())} · {e(channel["status"].replace("_", " "))}</strong>'
                     f'<br>{e(changes)}<br>{evidence or "No receipt supplied"}</li>')
    pair = f'{e(rows[0]["version"])} → {e(rows[1]["version"])}'
    return (f'<section class="review"><p class="kicker">Private synthetic discovery preview · {e(rows[1]["artifact_id"])} {pair}</p>'
            f'<h2>{e(disposition)}</h2><p>{e(reason)}</p><p>Likelihood: not assessed · No model review has run.</p>'
            f'<ul>{"".join(links)}</ul><p>Evidence origin: {e(comparison["source_kind"].replace("_", " "))}; '
            f'capture/attribution limits remain attached to each channel. '
            f'<a href="receipts/{digest(comparison)}.json">Comparison and coverage</a> · '
            f'<a href="receipts/{comparison["contract_sha256"]}.json">Pinned contract</a></p>'
            f'<p>Review queue: disabled · {queue["selection_state"].replace("_", " ")} · '
            '<a href="review-dry-run.json">Dry-run receipt</a></p></section>')


def preview(data, contract, envelope, record_pins, profile, output):
    """No public record mutations, worker dispatch, acquisition or network calls."""
    comparison = compare(contract, envelope)
    records, _ = load_data(data)
    selected = [select(records, pin) for pin in record_pins]
    rows = [row for row, _ in selected]
    before, after = rows
    require(all(before[key] == after[key] for key in ("artifact_id", "package", "os", "cpu", "scope"))
            and before["version"] != after["version"] and before["scanned_at"] <= after["scanned_at"]
            and (before["released_at"] is None or after["released_at"] is None
                 or before["released_at"] <= after["released_at"])
            and all(row["artifact_sha256"] == comparison["artifact_sha256"][role] for role, row in zip(ROLES, rows)),
            "comparison does not match immutable release pair")
    token(profile)
    disposition, reason = recommendation(comparison)
    selection = {"artifact_id": after["artifact_id"], "version": after["version"], "record_sha256": record_pins[1]}
    eligible = (after["scope"] == "verified-tgz-all-regular-members" and after["coverage"]["complete"]
                and after["coverage"]["scanned_files"] > 0)
    recommended = disposition == "Review recommended"
    policy = {"schema_version": 1, "enabled": False, "review_profile_id": profile,
              "artifact_ids": [after["artifact_id"]] if eligible else [],
              "records": [selection] if eligible and recommended else []}
    compiled = json.loads(compile_queue(data, policy))
    require(not compiled["jobs"], "dry-run unexpectedly enabled queue")
    queue = {"schema_version": 1, "enabled": False, "job_count": len(compiled["jobs"]),
             "selection_state": ("recommended_for_owner_review" if policy["records"] else
                                 "ineligible_record_scope" if recommended else "not_selected"),
             "proposed_selection": selection if policy["records"] else None,
             "would_be_job_id": build_job(*selected[1], profile)["job_id"] if policy["records"] else None,
             "comparison_sha256": digest(comparison)}
    require(not output.exists() and not output.is_symlink() and ROOT not in output.resolve().parents,
            "preview requires a new output outside the repository")
    output.mkdir(mode=0o700)
    try:
        render_public(data, output, synthetic=True)
        page = output / "index.html"
        panel = render_panel(comparison, envelope["receipts"], rows, disposition, reason, queue)
        page.write_text(page.read_text(encoding="utf-8").replace("<main>", "<main>" + panel, 1), encoding="utf-8")
        (output / "receipts").mkdir()
        for item in (contract, comparison, *(receipt for pair in envelope["receipts"].values() for receipt in pair.values())):
            (output / "receipts" / (digest(item) + ".json")).write_bytes(canonical(item))
        (output / "review-dry-run.json").write_bytes(canonical(queue))
    except Exception:
        shutil.rmtree(output)
        raise
    return queue


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--synthetic-preview", action="store_true", required=True)
    parser.add_argument("--data", type=Path, required=True, help="private local synthetic immutable records")
    parser.add_argument("--contract", type=Path, required=True)
    parser.add_argument("--receipts", type=Path, required=True)
    parser.add_argument("--baseline-record-sha256", required=True)
    parser.add_argument("--candidate-record-sha256", required=True)
    parser.add_argument("--review-profile", required=True)
    parser.add_argument("--output", type=Path, required=True, help="new private directory outside checkout")
    args = parser.parse_args()
    try:
        queue = preview(args.data, read_bounded(args.contract), read_bounded(args.receipts),
                        (args.baseline_record_sha256, args.candidate_record_sha256), args.review_profile, args.output)
    except (ValueError, OSError, TypeError, KeyError, AttributeError, IndexError, RecursionError, OverflowError):
        print('{"schema_version":1,"status":"refused","enabled":false}')
        return 1
    print(canonical(queue).decode("ascii"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
