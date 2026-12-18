"""Compare SQLite commit schedules on disposable counters, not service data."""

import math
from pathlib import Path
import sqlite3
import tempfile
import time


def measure(directory, rows, interval):
    db = sqlite3.connect(directory / "counters.db", isolation_level=None)
    try:
        db.executescript("""
            PRAGMA journal_mode=DELETE;
            PRAGMA synchronous=EXTRA;
            PRAGMA foreign_keys=ON;
            PRAGMA trusted_schema=OFF;
            CREATE TABLE counters (id INTEGER PRIMARY KEY, tick INTEGER NOT NULL);
            """)
        assert db.execute("PRAGMA journal_mode").fetchone() == ("delete",)
        assert db.execute("PRAGMA synchronous").fetchone() == (3,)
        db.execute("BEGIN IMMEDIATE")
        db.executemany("INSERT INTO counters VALUES (?,0)", [(i,) for i in range(rows)])
        db.commit()
        samples = []

        def write(tick, ids):
            start = time.perf_counter_ns()
            db.execute("BEGIN IMMEDIATE")
            db.executemany("UPDATE counters SET tick=? WHERE id=?", ((tick, i) for i in ids))
            db.commit()
            samples.append((time.perf_counter_ns() - start) / 1e6)

        # Thirty simulated seconds, no pacing. Each device changes once per tick.
        for tick in range(1, 31):
            if interval == 0:
                for i in range(rows):
                    write(tick, [i])
            elif tick % interval == 0:
                write(tick, range(rows))
        assert db.execute("SELECT count(*) FROM counters WHERE tick=30").fetchone() == (rows,)
        samples.sort()
        print(
            f"{rows=} {interval=} commits={len(samples)} total_ms={sum(samples):.2f} "
            f"p95_ms={samples[math.ceil(0.95 * len(samples)) - 1]:.2f} max_ms={samples[-1]:.2f}"
        )
    finally:
        db.close()


if __name__ == "__main__":
    print("SQLite", sqlite3.sqlite_version)
    for size, seconds in [(100, 0), (100, 1), (100, 5), (1024, 1)]:
        with tempfile.TemporaryDirectory(prefix="tg-counters-", dir=".") as scratch:
            measure(Path(scratch), size, seconds)
