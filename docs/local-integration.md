# Required local integration testing

Run this suite before submitting changes to CLI commands or API behavior. Unit
and CI smoke tests do not replace this local check. The suite invokes the real
CLI in subprocesses against a running local Interlynk API and its workers.

```bash
# Install the normal runtime dependencies first.
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/python -m unittest discover -s tests
.venv/bin/python tests/local_integration.py --run --env-file .env
```

Configure these values in the repository's ignored `.env` file:

```dotenv
INTERLYNK_API_URL=http://localhost:3000/lynkapi
INTERLYNK_SECURITY_TOKEN=your-local-organization-token
```

The API must have database migrations applied and background processing workers
running. The token needs product/version/component creation, upload, download,
report, vulnerability, and policy read access. The runner does not start the
backend. Only `localhost`, `127.0.0.1`, and `::1` API hosts are accepted. Use a local
disposable organization; the suite creates persistent data. `.env` values override
the shell without executing shell code. Do not commit tokens or `.env`.

`--run` is mandatory. The runner is deliberately outside automatic test discovery
and CI. Each invocation uses unique product names and a unique
`/tmp/pylynk-integration-*` report directory. Override it with `--report-dir PATH`.
The CLI has no delete command, so products and their resources are retained for
inspection and manual removal. Their IDs are in `results.json`.

## Coverage

| Commands | Checks |
|---|---|
| `version`, command help | Version output and parser help |
| `prods`, `vers` | Live resource identity in JSON/CSV, table output, empty environment, missing names |
| `prods create`, `vers create` | Duplicate/blank names, environment defaults and case, IDs, draft/finalized lifecycle, explicit replacement |
| `parts add` | Named/ID selectors, duplicate/self/cyclic links, missing sources, explicit targets |
| `components copy` | Ambiguity, version disambiguation, metadata preservation, duplicate guard, primary preservation, part boundaries |
| `status`, `vulns` | Finalized fixture status, empty vulnerability results, column discovery |
| `upload`, `download` | Generated CycloneDX fixture, bounded ingestion polling, converted/original content, missing file/ID, invalid boolean/stage |
| `report` | MIT attribution CSV contents, unknown product and unsupported type |
| `gate` | Live verdict-to-exit-code contract, explicit version requirement, unknown ID, conflicting filters |
| `vex update`, `vex bulk-update` | Unknown vulnerability ID, missing file, malformed JSON, wrong JSON shape, missing action |
| Authentication | Missing and invalid tokens |
| Partial writes | Real backend with a local proxy injecting primary creation/finalization failures; recovery IDs and persisted drafts |

The creation scenarios are shared with `tests/local_creation_cases.py`. The full
suite additionally treats its former observational cases as required successes.
Timeouts, unexpected exit codes, tracebacks, invalid output, and failed content
assertions fail the run. An expected validation error is a passing case. Reports
include commands, outputs, assertions, and IDs; the configured token is redacted.
A failed prerequisite aborts dependent work and records a failure. Nonzero runner
exit means the local check did not pass.

Policy coverage checks the verdict produced by the current local policies; it
does not provision all possible policy outcomes. Successful VEX mutations and
nonempty vulnerability output need a deterministic vulnerability seed and are
not covered by this suite yet. The tiny upload fixture deliberately avoids
relying on an external vulnerability feed. Download coverage currently uses
CycloneDX JSON, not every supported serialization.

Attach the local command, backend revision, case count, and pass/fail summary to
PRs affecting CLI/API behavior. Investigate failures rather than accepting them
as a substitute for passing local tests.
