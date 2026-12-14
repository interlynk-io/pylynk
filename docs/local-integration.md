# Optional local integration testing

This suite is opt-in and is not required for normal testing or PR submission.
The normal test command is `.venv/bin/python -m unittest discover -s tests`;
it does not run integration tests or require a backend. CI API integration smoke
tests are also optional and run only through manual workflow dispatch.

To explicitly test against a local Interlynk instance and its workers:

```bash
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/python tests/local_integration.py --run --env-file .env
```

Configure the repository's ignored `.env` file:

```dotenv
INTERLYNK_API_URL=http://localhost:3000/lynkapi
INTERLYNK_SECURITY_TOKEN=your-local-organization-token
```

The API needs current migrations, running workers, and vulnerability scanning
enabled for newly created products. The token needs product/version/component
creation, upload/download, reports, vulnerability read/edit, custom vulnerability
creation, and policy creation/scanning permissions. Custom vulnerability scans
must work without an external feed: `Vulns::ScanningService` must explicitly load
`vulns/client/response`. The runner does not start or configure the backend.

Only `localhost`, `127.0.0.1`, and `::1` API hosts are accepted. Use a disposable
local organization. `.env` values override the shell without executing shell code.
Never commit tokens or `.env`.

`--run` is mandatory. Tests are outside automatic discovery and CI. Each invocation
uses unique product names and a unique `/tmp/pylynk-integration-*` directory;
`--report-dir PATH` overrides the directory. Use a fresh directory for each run.
The suite retains products, versions, components, custom vulnerabilities and
policies for inspection. Policies are scoped to the newly created test environment
and have ticket creation and notifications disabled. Resource IDs are recorded in
`results.json`; delete the retained test products/policies manually when finished.

## Live coverage

| Commands | Checks |
|---|---|
| `version`, command help | Version output and parser help |
| `prods`, `vers` | JSON/CSV resource identity, tables, empty environment, missing names, version cursor pagination |
| `prods create`, `vers create` | Duplicate/blank names, environment defaults and case, IDs, draft/finalized lifecycle, explicit replacement |
| `parts add` | Named/ID selectors, duplicate/self/cyclic links, missing sources, explicit targets, concurrent duplicate attachment |
| `components copy` | Ambiguity, version selection, metadata and primary preservation, duplicate guard, part boundaries, cursor pagination, concurrent guarded copies |
| `status` | Name/ID selection, nonexistent ID rejection, valid JSON with default environment |
| `upload` | CycloneDX JSON/XML and SPDX JSON ingestion; malformed, empty, missing and non-SBOM files; explicit rejection of unsupported SPDX tag-value |
| `download` | Original JSON/XML, CycloneDX 1.4/1.5/1.6 and SPDX 2.3 conversion, version ID/name, lite/unpackaged/support flags, CSV support export, all vulnerability boolean aliases, invalid flags and output paths |
| `vulns` | Two deterministic custom findings; JSON/CSV/table values, detail columns, name/ID/default-environment selection, cursor pagination |
| `vex update` | Name/ID selection, ambiguity, status normalization and IDs, persisted detail/note/justification/impact/response/action/fixed-in fields |
| `vex bulk-update` | Repeated IDs, CSV/JSON and name-based rows, distinct payload groups, Unicode/quotes/newlines, readback, mixed valid/invalid names rejected before any write, empty/malformed files and invalid status |
| `gate` | Scoped passing/failing/warning policies, ID/name filters, warn threshold, explicit version requirement |
| `report` | MIT/Apache expressions, Unicode and CSV quoting, license text, no-license results, explicit ID, pagination, unwritable output |
| Authentication | Missing/invalid tokens |

The fixture contains no package identifiers that require an external vulnerability
feed. A custom vulnerability is attached to two test components and explicitly
scanned before VEX testing. Writes are checked through subsequent API reads.

## Local HTTP fault coverage

A loopback HTTP server forwards untouched operations to the real API and injects
selected responses. These tests exercise CLI subprocesses and HTTP handling;
they do **not** claim the backend actually produced those failures.

- Primary creation/finalization failures with persisted draft recovery IDs.
- Every gate verdict and exit code, unknown verdicts, polling to completion and
  timeout/error behavior.
- Status mapping for not-started, in-progress, finished and unknown/error scans.
- Download processing waits, stage mapping, successful completion and timeout.
- Upload retry counts for 500/429, retry exhaustion, and no retry for 400/401/403.
- GraphQL errors inside HTTP 200, null/missing upload results and invalid JSON.
- Vulnerability/report read errors and failure on a later vulnerability page.
- Custom-field and propagation payload forwarding, plus custom-field file errors.

Reports label injected cases separately from live cases. Pagination cases use a
local proxy to reduce page size while reading real API data; their proxy use is
also labelled. No other deployment, role, operating system or backend version is
needed for this suite.

## Results and boundaries

`results.json` and `results.md` include commands, exits, assertions, resource IDs
and output with the configured token redacted. Expected operational/parser errors
count as passes. Timeouts, tracebacks, wrong exit codes and failed assertions fail
the run. Section prerequisite failures are recorded and independent sections
continue; they never silently skip a missing fixture. The runner exits nonzero if
any case fails. Setup and section checks are included in the reported case count.

Cross-deployment compatibility, real restricted-role matrices, enterprise custom
field persistence, propagation into other products, and external vulnerability
feed availability remain outside this single-instance suite. Custom-field and
propagation argument forwarding are tested locally with injected responses.

When you choose to run this suite, attach the command, backend revision/local
patches, case count and result summary to the PR. Investigate failures rather than treating them as passing checks.
