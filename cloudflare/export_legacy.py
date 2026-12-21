"""Create a data-only D1 import from a consistent, read-only SQLite snapshot."""
import math
import os
from pathlib import Path
import sqlite3
import sys
import tempfile

TABLES = {
    "settings": ("key", "value"),
    "channels": ("id", "name", "password", "version", "owner"),
    "notes": ("id", "channel", "title", "body", "version", "updated", "owner"),
}

def literal(v):
    if v is None:
        return "NULL"
    if type(v) is int or type(v) is float and math.isfinite(v):
        return repr(v)
    if isinstance(v, str):
        return "CAST(X'" + v.encode().hex() + "' AS TEXT)"
    raise ValueError("Unexpected legacy field type")

source, dest = (Path(x).resolve() for x in sys.argv[1:])
if dest.suffix != ".sql-export" or dest.exists():
    raise SystemExit("Specify a new .sql-export file.")
db = sqlite3.connect(":memory:")
with sqlite3.connect(source.as_uri() + "?mode=ro", uri=True, timeout=10) as old:
    old.backup(db)
if db.execute("PRAGMA quick_check").fetchone() != ("ok",):
    raise SystemExit("SQLite integrity check failed.")
if db.execute("PRAGMA foreign_key_check").fetchone() is not None:
    raise SystemExit("SQLite contains invalid foreign keys.")
if not db.execute("SELECT 1 FROM settings WHERE key='admin'").fetchone():
    raise SystemExit("Expected administrator setting is absent.")
fd, tmp = tempfile.mkstemp(prefix=".notepad-", suffix=".sql-export", dir=dest.parent)
counts = {}
try:
    with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as out:
        for table, cols in TABLES.items():
            actual = {r[1] for r in db.execute(f"PRAGMA table_info({table})")}
            selection = ",".join("NULL AS owner" if col == "owner" and col not in actual else col for col in cols)
            counts[table] = 0
            for row in db.execute(f"SELECT {selection} FROM {table} ORDER BY {cols[0]}"):
                row = list(row)
                rest = []
                if table == "notes":
                    body = row[3]
                    row[3] = body[:7000]
                    rest = (body[i:i+7000] for i in range(7000, len(body), 7000))
                out.write(f"INSERT INTO {table} ({','.join(cols)}) VALUES ({','.join(map(literal,row))});\n")
                for chunk in rest:
                    out.write(f"UPDATE notes SET body=body||{literal(chunk)} WHERE id={literal(row[0])};\n")
                counts[table] += 1
    os.link(tmp, dest)
finally:
    os.unlink(tmp)
    db.close()
print("Export counts: " + ", ".join(f"{table}={count}" for table,count in counts.items()))
