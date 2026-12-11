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
| Component kind | Unsupported kind | Reject invalid kind before creating an SBOM |
| Drafts | Create without `--finalize`, list by name | Persist and list drafts immediately |
| Finalization | Create with `--finalize` | Persist lifecycle `created` after primary creation |
| Finalized version edits | Copy a component into a finalized version | Backend changes lifecycle to `edited` |
| Parts | Named cross-environment link, duplicate link, self-link, invalid source | Create one link; reject duplicate/self/invalid links |
| Explicit target | Omitted version, conflicting selectors, wrong product-name case | Fail; never select latest |
| Component selection | Same name with different versions, explicit version | Reject ambiguity; select exact name/version |
| Copy metadata | License expression and SHA-256 checksum | Preserve metadata and create a new component ID |
| Copy twice | Default copy and `--check-duplicate` | Default creates an independent copy; checked copy rejects an existing name/version |
| Duplicate copied names | Select duplicates by name and version | Reject ambiguity; use component ID to disambiguate |
| Part boundaries | Component exists only in an attached part | Source search excludes parts |
| Invalid component selection | Missing source version, nonexistent component ID, conflicting selectors | Nonzero exit |
| Primary preservation | Copy into an existing target | Target primary remains unchanged |
| Partial primary creation | Inject error for `CreateComponent` | Nonzero exit, persisted draft, recoverable SBOM ID |
| Partial finalization | Inject error for `FinalizeVersion` | Nonzero exit, persisted draft and primary, recovery IDs |
| Duplicate version labels | Default creation, then `--replace` | Default rejects; explicit replacement makes the earlier version an alternative |

The two injected failures use a temporary localhost HTTP proxy. All other requests
reach the real server; only the named mutation receives a simulated GraphQL error.
These verify recovery behavior, not actual backend authorization failures.

## Backend regression coverage

The companion backend tests cover:

- Invalid kinds leave components and the current primary unchanged.
- Duplicate labels are checked under an environment lock; explicit replacement
  succeeds even when timestamps would otherwise favor the earlier version.
- Two simultaneous primary creates with the same label produce one success and
  one recoverable rejection. Two simultaneous checked copies produce one component.
- Duplicate and opposite part links are serialized; self-links and deeper cycles
  are rejected. No cyclic graph is left in the live server.
- Read-only roles, product-scoped tokens, and cross-organization component targets
  cannot bypass authorization.

Remaining extended scenarios include response loss *after* a committed write,
concurrent product-name creation, pagination with large live fixtures, and rich
Unicode/metadata combinations. Creation is not generally idempotent; reconcile
stored IDs before retrying after a lost response.

## Confirmed local results after fixes

All **43 live cases passed**. Reports are in `/tmp/pylynk-edge-cases-fixed/`.

- Unsupported kinds are rejected before a version is created.
- Existing version labels require explicit `--replace`.
- Repeated copies remain independent by default. `--check-duplicate` rejects an
  exact name/version already directly in the target, including its primary.
- Finalized versions become `edited` when components change, as before.
- Environment names ignore case but do not trim surrounding whitespace. Product
  names remain exact and case-sensitive in CLI lookup.
- Both injected failure stages preserve actual server-side drafts and return
  recoverable IDs. The finalization failure also preserves the primary component.
