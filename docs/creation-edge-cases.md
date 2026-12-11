# Local creation edge cases

Run the opt-in suite against the localhost server configured in `.env`:

```bash
.venv/bin/python tests/local_creation_cases.py --run
```

The runner creates a uniquely named `pylynk-edge-*` product and retains its versions,
parts, and components for inspection. It never prints credentials and refuses a
non-local API URL. Each run uses a fresh product. Reports contain exact commands,
exit codes, output, resource IDs, and pass/fail results:

- `/tmp/pylynk-edge-cases/results.md`
- `/tmp/pylynk-edge-cases/results.json`

Use `--report-dir /tmp/another-run` to retain multiple reports. Exit status is nonzero
when an expectation fails. An expected command failure counts as a passing test.
Cases marked `observe` record behavior without prescribing a duplicate-handling policy.

## Matrix

| Area | Cases | Expected behavior |
|---|---|---|
| Products | Normal creation, duplicate name, whitespace name | Create once; reject duplicates and blank names |
| Environment selection | Omitted environment, mixed-case `production`, environment ID | Default to `default`; environment names are case-insensitive; IDs work with a primary name |
| Invalid selection | Missing product/environment, malformed or unknown IDs, conflicting names and IDs | Nonzero exit; no target guessed |
| Required version fields | Missing/blank label, blank primary name, ID without primary name | Fail before creating a version |
| Component kind | Unsupported kind | Reject invalid kind; currently a known failing expectation |
| Drafts | Create without `--finalize`, list by name | Persist and list drafts immediately |
| Finalization | Create with `--finalize` | Persist lifecycle `created` after primary creation |
| Finalized version edits | Copy a component into a finalized version | Backend changes lifecycle to `edited` |
| Parts | Named cross-environment link, duplicate link, self-link, invalid source | Create one link; reject duplicate/self/invalid links |
| Explicit target | Omitted version, conflicting selectors, wrong product-name case | Fail; never select latest |
| Component selection | Same name with different versions, explicit version | Reject ambiguity; select exact name/version |
| Copy metadata | License expression and SHA-256 checksum | Preserve metadata and create a new component ID |
| Copy twice | Same component copied twice | Record whether backend rejects or creates another independent copy |
| Duplicate copied names | Select duplicates by name and version | Reject ambiguity; use component ID to disambiguate |
| Part boundaries | Component exists only in an attached part | Source search excludes parts |
| Invalid component selection | Missing source version, nonexistent component ID, conflicting selectors | Nonzero exit |
| Primary preservation | Copy into an existing target | Target primary remains unchanged |
| Partial primary creation | Inject error for `CreateComponent` | Nonzero exit, persisted draft, recoverable SBOM ID |
| Partial finalization | Inject error for `FinalizeVersion` | Nonzero exit, persisted draft and primary, recovery IDs |
| Duplicate version labels | Create identical labels twice, then resolve by name | Record replacement behavior; verify the earlier version becomes an alternative and names resolve to the new direct version |

The two injected failures use a temporary localhost HTTP proxy. All other requests
reach the real server; only the named mutation receives a simulated GraphQL error.
These verify recovery behavior, not actual backend authorization failures.

## Additional isolated tests

These need separate fixtures or a transactional backend test rather than the live
runner above:

- Read-only, product-scoped, and cross-organization credentials: verify denied
  writes and that inaccessible IDs do not reveal another tenant's resources.
- Part cycles (`A → B → A`, including deeper cycles): verify rejection in an
  isolated transaction. Do not leave cycles in the live server's background-job data.
- Concurrent same-name product creation and duplicate part attachment: verify
  uniqueness and clear errors under races.
- More than 100 products, environments, versions, or components: verify all pages
  and ambiguity spanning pages. Python regressions already cover selected paging cases.
- Finalization twice, finalization of archived versions, and writes to disabled
  environments: verify lifecycle and permission errors using isolated fixtures.
- A response lost *after* a successful mutation: reconcile stored state before
  retrying; creation is not guaranteed to be idempotent.
- Rich metadata: supported checksum algorithms, Unicode, long names, null/empty
  fields, and unsupported metadata. Check preservation and explicit limitations.

## Observed on the local server

The confirmed live run exercised 39 cases: 38 passed and one exposed the unsupported-kind
validation gap. Reports for that run are in `/tmp/pylynk-edge-cases-confirmed/`.
Follow-up inspection confirmed that duplicate
version creation replaces the earlier direct version: the earlier ID remains
accessible as an alternative. Name lookup therefore has one direct match, rather
than overlooking an ambiguity. The runner checks this state explicitly.

Notable behaviors:

- **Validation gap:** `--kind not-a-valid-kind` is accepted. The suite retains a
  failing expectation so this remains visible until validation is implemented.
- Duplicate product names and part links are rejected.
- Copying the same component twice creates two independent records. Name/version
  lookup then fails as ambiguous, requiring a component ID.
- Copying into a finalized version changes its lifecycle from `created` to `edited`.
- Environment names ignore case but do not trim surrounding whitespace. Product
  names are exact and case-sensitive in CLI lookup.
- Both injected failure stages preserve actual server-side drafts and return
  recoverable IDs. The finalization failure also preserves the primary component.

These are observations, not fixes. The test suite does not change application behavior.
