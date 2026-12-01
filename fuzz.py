"""
fuzz.py - random fuzzer for 10 methods of slikube (KubeSec).
Run: python fuzz.py [iterations]   (default 300 per method, fixed seed)
Writes unique crashes to fuzz_results.log. Exits 0 so CI always uploads the log.
"""
import os
import random
import string
import sys
import tempfile
import traceback

import parser as kparser
import scanner

SEED = 5710
ITERS = int(sys.argv[1]) if len(sys.argv) > 1 else 300
random.seed(SEED)


def rand_str():
    pool = string.printable + "äöü漢字\x00‮"
    return "".join(random.choice(pool) for _ in range(random.choice([0, 1, 5, 50, 500])))


def rand_scalar():
    return random.choice([None, True, 0, -1, 3.14, float("nan"), b"bytes", rand_str(), rand_str()])


def rand_obj(depth=0):
    r = random.random()
    if depth > 3 or r < 0.4:
        return rand_scalar()
    if r < 0.7:
        return {random.choice([rand_str(), 1, None, "kind", "name"]): rand_obj(depth + 1)
                for _ in range(random.randint(0, 4))}
    return [rand_obj(depth + 1) for _ in range(random.randint(0, 4))]


def deep(n):
    d = "x"
    for _ in range(n):
        d = {"k": d}
    return d


def fuzz_file_arg(func):
    """count_initial_comment_line takes a path: write random content to a temp file."""
    fd, path = tempfile.mkstemp()
    os.close(fd)
    mode = random.choice(["text", "binary", "yaml"])
    with open(path, "wb") as f:
        if mode == "binary":
            f.write(os.urandom(random.randint(0, 200)))
        elif mode == "yaml":
            f.write(random.choice(["#c\n---\nkind: Pod\n", "\n\n---\n#x\n", "---\n", ""]).encode())
        else:
            f.write(rand_str().encode("utf-8", "ignore"))
    try:
        return func(path), path
    finally:
        os.remove(path)


# (name, callable taking no args -> runs one random call, returns repr of input)
def t_user():          a = rand_scalar(); scanner.isValidUserName(a); return a
def t_pass():          a = rand_scalar(); scanner.isValidPasswordName(a); return a
def t_key():           a = rand_scalar(); scanner.isValidKey(a); return a
def t_secret():        a = rand_scalar(); scanner.checkIfValidSecret(a); return a
def t_weird():         a = rand_scalar(); kparser.checkIfWeirdYAML(a); return a
def t_keyminer():      a = (rand_obj(), rand_scalar()); kparser.keyMiner(*a); return a
def t_getvals():       a = (rand_obj(), rand_scalar()); kparser.getValsFromKey(a[0], a[1], []); return a
def t_single():        a = [rand_obj() for _ in range(random.randint(0, 4))]; kparser.getSingleDict4MultiDocs(a); return a
def t_updatepaths():   a = [random.choice(["[3].metadata.name", "/[0].a", rand_str(), None, 5]) for _ in range(random.randint(0, 5))]; kparser.update_json_paths(a); return a
def t_comment():       return fuzz_file_arg(kparser.count_initial_comment_line)[1]


TARGETS = [
    ("scanner.isValidUserName", t_user),
    ("scanner.isValidPasswordName", t_pass),
    ("scanner.isValidKey", t_key),
    ("scanner.checkIfValidSecret", t_secret),
    ("parser.checkIfWeirdYAML", t_weird),
    ("parser.keyMiner", t_keyminer),
    ("parser.getValsFromKey", t_getvals),
    ("parser.getSingleDict4MultiDocs", t_single),
    ("parser.update_json_paths", t_updatepaths),
    ("parser.count_initial_comment_line", t_comment),
]

# fixed edge cases that random generation rarely hits
EDGE = {
    "parser.keyMiner": [lambda: kparser.keyMiner(deep(5000), "y")],
    "parser.getSingleDict4MultiDocs": [lambda: kparser.getSingleDict4MultiDocs([[]])],
}


def main():
    bugs = {}
    for name, fn in TARGETS:
        calls = [fn] * ITERS + EDGE.get(name, [])
        for call in calls:
            inp = None
            try:
                inp = call()
            except BaseException as e:  # noqa: B902 - fuzzing wants everything
                key = (name, type(e).__name__)
                if key not in bugs:
                    bugs[key] = (str(e)[:150], traceback.format_exc().strip().splitlines()[-3:])
    lines = [f"fuzz.py seed={SEED} iterations={ITERS} methods={len(TARGETS)}"]
    lines.append(f"unique bugs: {len(bugs)}")
    for (name, exc), (msg, tb) in bugs.items():
        lines.append(f"\n[BUG] {name} -> {exc}: {msg}")
        lines.extend("    " + t for t in tb)
    out = "\n".join(lines)
    print(out)
    with open("fuzz_results.log", "w", encoding="utf-8") as f:
        f.write(out + "\n")


if __name__ == "__main__":
    main()
