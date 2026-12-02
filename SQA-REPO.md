# SQA Report

## 1. Fuzzing (`fuzz.py`)
Fixed-seed random fuzzer (300 calls per method + 2 edge cases) over 10 methods: `scanner.isValidUserName`, `isValidPasswordName`, `isValidKey`, `checkIfValidSecret`; `parser.checkIfWeirdYAML`, `keyMiner`, `getValsFromKey`, `getSingleDict4MultiDocs`, `update_json_paths`, `count_initial_comment_line`. Inputs: None, numbers, NaN, bytes, huge/unicode strings, nested dicts/lists, random binary files. Runs in GitHub Actions; log uploaded as artifact (`fuzz_results.log`, sample in `fuzz_results_sample.log`).

### Bugs found
| Method | Exception | Cause |
|---|---|---|
| `parser.checkIfWeirdYAML` | TypeError | no type check; non-string input (float/None) is not iterable |
| `parser.keyMiner` | RecursionError | unbounded recursion on deeply nested data |
| `parser.getSingleDict4MultiDocs` | IndexError | `dic[0]` on an empty list document |
| `parser.getSingleDict4MultiDocs` | TypeError | non-string key (e.g. None) concatenated with a string |
| `parser.update_json_paths` | TypeError | regex `.sub` on a non-string path |
| `parser.count_initial_comment_line` | UnicodeDecodeError | non-UTF-8 file read without error handling |

Also found by running the tool: `main.py` lacked `import typer`/`Path` and never called `typer.run(main)`, so it crashed on start (fixed).

## 2. Forensics (`forensics.py`)
`@forensic` decorator appends a JSON line per call to `forensics.log`: UTC timestamp, module, function, arguments, SHA-256 of any file argument, result or exception, duration. Applied to 10 methods: `scanner.runScanner`, `scanSingleManifest`, `scanForSecrets`, `scanForOverPrivileges`, `scanForHTTP`; `parser.loadMultiYAML`, `checkParseError`, `readYAMLAsStr`; `graphtaint.getYAMLFiles`, `mineSecretGraph`. Sample: `forensics_sample.log`.

## 3. Continuous integration (`.github/workflows/sqa.yml`)
On every push/PR: install deps, flake8 syntax lint, unit tests (`TEST_CONSTANTS`, `TEST_PARSING`), `fuzz.py`, `main.py` on `TEST_ARTIFACTS` (continue-on-error), upload `fuzz_results.log`, `forensics.log`, `SLIKUBE.sarif`. The old workflow only ran `TEST_PARSING.py`.

## 4. Screenshots
**CI run (green):** https://github.com/chase-car/CHASECARITHERS-FALL2026-SQA/actions

![CI run](screenshots/ci-run.png)

![CI artifacts](screenshots/ci-artifacts.png)

**Fuzzing output (6 bugs found):**

![Fuzz output](screenshots/fuzz-output.png)

**Forensics log sample:**

![Forensics log](screenshots/forensics-log.png)

Note: the `main.py` step in CI is marked `continue-on-error`. It fails on the runner (exit code 1) because of an external `yq` dependency, so the run still shows green. The unit tests, lint, `fuzz.py` and log upload all pass.

## 5. Lessons learned
- Fuzzing finds missing input validation quickly and most bugs were unchecked types.
- Many existing tests use hardcoded paths from the author's machine, so they cannot run in CI.
- `requirements.txt` was UTF-16 and broke `pip install -r`. It fails because parser.show_line_for_paths calls the yq command without error handling, and yq exits with an error on fp.no.reso10.yaml, which crashes the whole run. This is a bug in the original tool. The forensics log is still written up to that point.
- Forensic logging with hashes gives an audit trail for which file was analysed and what happened.
