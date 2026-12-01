"""forensics.py - @forensic decorator: appends one JSON line per call to forensics.log
(timestamp, function, args, SHA-256 of file arguments, result/exception, duration)."""
import functools, hashlib, json, os, time
from datetime import datetime, timezone

LOG_FILE = os.environ.get("FORENSICS_LOG", "forensics.log")


def _short(v, n=120):
    return repr(v)[:n]


def _sha256(v):
    try:
        if isinstance(v, str) and os.path.isfile(v):
            return hashlib.sha256(open(v, "rb").read()).hexdigest()
    except OSError:
        pass
    return None


def forensic(func):
    @functools.wraps(func)
    def wrapper(*args, **kwargs):
        rec = {"time": datetime.now(timezone.utc).isoformat(), "module": func.__module__,
               "function": func.__name__, "args": [_short(a) for a in args],
               "sha256": {_short(a, 60): h for a in args if (h := _sha256(a))}}
        start = time.perf_counter()
        try:
            result = func(*args, **kwargs)
            rec["result"] = _short(result)
            return result
        except Exception as e:
            rec["exception"] = f"{type(e).__name__}: {e}"[:200]
            raise
        finally:
            rec["seconds"] = round(time.perf_counter() - start, 6)
            with open(LOG_FILE, "a", encoding="utf-8") as f:
                f.write(json.dumps(rec) + "\n")
    return wrapper
