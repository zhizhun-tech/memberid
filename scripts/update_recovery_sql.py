"""Refresh the version guard in the standalone, offline recovery procedure."""

from pathlib import Path
import re


if __name__ == "__main__":
    root = Path(__file__).resolve().parents[1]
    versions = (root / "internal/recovery/schemas.txt").read_text().split()
    if not versions or any(not re.fullmatch(r"[1-9][0-9]*", v) for v in versions):
        raise ValueError("expected a nonempty list of positive schema numbers")
    if list(map(int, versions)) != sorted(set(map(int, versions))):
        raise ValueError("expected unique schema numbers in ascending order")
    script = root / "docs/recovery-sessions.sql"
    sql, count = re.subn(r"\(SELECT version FROM memberid_schema\) NOT IN \([\d, ]+\) THEN",
                         "(SELECT version FROM memberid_schema) NOT IN (" + ", ".join(versions) + ") THEN",
                         script.read_text(encoding="utf-8"))
    if count != 1:
        raise ValueError("expected one recovery schema guard")
    script.write_text(sql, encoding="utf-8", newline="\n")
