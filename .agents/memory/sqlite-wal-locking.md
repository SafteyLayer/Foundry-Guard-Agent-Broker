---
name: SQLite WAL shared connection
description: Why broker.py uses a single shared SQLite WAL connection guarded by an RLock instead of per-request sqlite3.connect() calls
---
Keep a single shared `sqlite3.Connection` guarded by a `threading.RLock()` (with `PRAGMA journal_mode=WAL` set once in `init_db`) rather than opening/closing fresh connections per FastAPI worker thread.

**Why:** Opening many concurrent `sqlite3.connect()` handles to the same WAL database file across FastAPI's AnyIO threadpool under live browser polling stalled on container filesystem locks (`futex_do_wait`), causing all DB-backed endpoints to time out while static routes kept responding.

**How to apply:** Whenever adding new SQLite queries or endpoints in `broker.py`, reuse `_get_conn()` inside `with _db_lock:` and never call `conn.close()` on the shared handle.
