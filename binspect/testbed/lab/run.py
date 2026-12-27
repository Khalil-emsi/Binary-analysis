"""Replays log events through the Sigma rules binspect generated.

The rules are converted by pySigma, the reference Sigma library, and run as
SQL queries, much as a SIEM would. Usage: python run.py RULES_FOLDER
Exit code 1 if any event is not handled as events.jsonl says.
"""

import json
import sqlite3
import sys
from pathlib import Path

from sigma.backends.sqlite import sqliteBackend
from sigma.collection import SigmaCollection


def load_rules(folder):
    rules = []
    for path in sorted(Path(folder).glob("*.sigma.yml")):
        for rule in SigmaCollection.from_yaml(path.read_text(encoding="utf-8")).rules:
            query = sqliteBackend().convert_rule(rule)[0].replace("<TABLE_NAME>", "logs")
            rules.append((rule.title, rule.logsource, query))
    return rules


def alerts(rules, entry):
    """Titles of the rules that fire on one event."""
    event = entry["event"]
    db = sqlite3.connect(":memory:")
    db.execute("CREATE TABLE logs ({})".format(", ".join(f'"{name}"' for name in event)))
    db.execute("INSERT INTO logs VALUES ({})".format(", ".join("?" * len(event))), list(event.values()))
    # A SIEM only applies a rule to the kind of log the rule names.
    return {
        title
        for title, source, query in rules
        if source.category == entry["category"]
        and source.product in (None, entry["product"])
        and db.execute(query).fetchall()
    }


def main():
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    rules = load_rules(sys.argv[1])
    if not rules:
        sys.exit(f"no .sigma.yml files in {sys.argv[1]}")
    lines = (Path(__file__).parent / "events.jsonl").read_text(encoding="utf-8").splitlines()
    entries = [json.loads(line) for line in lines]

    unexpected = 0
    seen = set()
    for entry in entries:
        fired = alerts(rules, entry)
        seen |= fired
        expected = set(entry.get("alerts", []))
        ok = fired == expected
        unexpected += not ok
        status = "ALERT" if fired else "missed" if expected or "gap" in entry else "quiet"
        detail = ", ".join(sorted(fired)) or entry.get("gap", "")
        print(f"{status:7} {entry['note']}" + (f"  ({detail})" if detail else ""))
        if not ok:
            print(f"        UNEXPECTED, should be: {', '.join(sorted(expected)) or 'no alert'}")
    untested = {title for title, _, _ in rules} - seen
    for title in sorted(untested):
        print(f"        UNEXPECTED, rule never fired: {title}")

    print(f"\n{len(rules)} rules, {len(entries)} events, {unexpected + len(untested)} unexpected results")
    sys.exit(1 if unexpected or untested else 0)


if __name__ == "__main__":
    main()
