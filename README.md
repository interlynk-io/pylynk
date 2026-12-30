<!--
 Copyright 2025 Interlynk.io

 Licensed under the Apache License, Version 2.0 (the "License");
 you may not use this file except in compliance with the License.
 You may obtain a copy of the License at

     http://www.apache.org/licenses/LICENSE-2.0

 Unless required by applicable law or agreed to in writing, software
 distributed under the License is distributed on an "AS IS" BASIS,
 WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 See the License for the specific language governing permissions and
 limitations under the License.
-->

# `pylynk`: Command Line Tool for the Interlynk Platform

![GitHub all releases](https://img.shields.io/github/downloads/interlynk-io/pylynk/total)

`pylynk` is the official CLI tool for interfacing with Interlynk's SBOM management platform. Upload, download, and manage SBOMs (Software Bill of Materials) from your terminal or CI/CD pipelines.

## Installation

### Using pip

```bash
git clone https://github.com/interlynk-io/pylynk
cd pylynk
pip3 install -r requirements.txt
python3 pylynk.py --help
```

### Using Docker

```bash
docker pull ghcr.io/interlynk-io/pylynk:latest
```

Or build locally:

```bash
docker build -t pylynk .
```

## Authentication

Set your security token via environment variable (recommended):

```bash
export INTERLYNK_SECURITY_TOKEN=your_token_here
```

Or pass it with each command:

```bash
python3 pylynk.py prods --token your_token_here
```

## Quick Start

### Upload an SBOM

```bash
python3 pylynk.py upload --prod 'my-product' --sbom my-sbom.json
```

### Download an SBOM

```bash
python3 pylynk.py download --prod 'my-product' --verId 'version-id' --out-file sbom.json
```

### Enforce Policies in CI (PR Blocking)

```bash
python3 pylynk.py gate --prod 'my-product' --env 'default' --ver 'v1.0.0'
python3 pylynk.py gate --prod 'my-product' --env 'default' --ver 'v1.0.0' --policy-name 'No criticals'
# exit 0 = pass, 3 = policy failure, 4 = indeterminate (see docs/gate.md)
```

`gate` waits for the asynchronous policy scan and can evaluate either all
active policies or one active policy with `--policy-name` / `--policy-id`.

### List Vulnerabilities

```bash
python3 pylynk.py vulns --prod 'my-product' --env 'production'
```

### Update VEX

```bash
python3 pylynk.py vex update --prod 'my-product' --ver 'v1.0.0' --vuln CVE-2024-1234 --component lodash --status not_affected
```

### Generate an Attribution Report

```bash
python3 pylynk.py report --type attribution --prod 'my-product' --output-file attribution.csv
```

### Using Docker

```bash
# Upload
docker run -e INTERLYNK_SECURITY_TOKEN=$INTERLYNK_SECURITY_TOKEN \
  -v $(pwd):/app/data \
  ghcr.io/interlynk-io/pylynk upload --prod 'my-product' --sbom /app/data/my-sbom.json

# Download
docker run -e INTERLYNK_SECURITY_TOKEN=$INTERLYNK_SECURITY_TOKEN \
  -v $(pwd):/app/data \
  ghcr.io/interlynk-io/pylynk download --prod 'my-product' --verId 'version-id' --out-file /app/data/sbom.json
```

## Commands

| Command | Description | Documentation |
|---------|-------------|---------------|
| `prods` | List products | [docs/prods.md](docs/prods.md) |
| `vers` | List versions for a product | [docs/vers.md](docs/vers.md) |
| `status` | Check SBOM processing status | [docs/status.md](docs/status.md) |
| `upload` | Upload an SBOM | [docs/upload.md](docs/upload.md) |
| `download` | Download an SBOM | [docs/download.md](docs/download.md) |
| `gate` | Policy gate for CI/PR blocking | [docs/gate.md](docs/gate.md) |
| `vulns` | List vulnerabilities | [docs/vulns.md](docs/vulns.md) |
| `vex` | Update VEX data | [docs/vex.md](docs/vex.md) |
| `report` | Generate reports (e.g., attribution) | [docs/report.md](docs/report.md) |
| `version` | Show pylynk version | - |

## Output Formats

All commands support multiple output formats via `--output`:

- `table` - Human-readable table format (default)
- `json` - JSON format for programmatic use
- `csv` - CSV format for spreadsheet import

Commands with timestamps also support `--human-time` to display timestamps in human-friendly format (e.g., '2 days ago').

```bash
# Table format (default)
python3 pylynk.py prods

# JSON format
python3 pylynk.py prods --output json

# CSV format
python3 pylynk.py prods --output csv

# With human-friendly timestamps
python3 pylynk.py prods --human-time
```

## CI/CD Integration

PyLynk automatically detects CI environments (GitHub Actions, Bitbucket Pipelines, Azure DevOps) and captures build metadata during uploads.

See [docs/ci-cd.md](docs/ci-cd.md) for detailed CI/CD integration instructions.

## Environment Variables

| Variable | Description |
|----------|-------------|
| `INTERLYNK_SECURITY_TOKEN` | Authentication token (required) |
| `INTERLYNK_API_URL` | Override API endpoint (default: `https://api.interlynk.io/lynkapi`) |
| `PYLYNK_INCLUDE_CI_METADATA` | Control CI metadata collection (`auto`/`true`/`false`) |
| `PYLYNK_NO_NOTICES` | Set to `1` to hide Interlynk platform notices (scheduled maintenance, announcements). Otherwise each API command fetches them once (5 s timeout) and prints them on stderr before its own output; stdout is unchanged and a failed fetch prints nothing. |

## Debugging

Enable verbose output:

```bash
python3 pylynk.py prods --verbose
```

Point to a different API endpoint:

```bash
export INTERLYNK_API_URL=http://localhost:3000/lynkapi
```

## Troubleshooting

| Error | Solution |
|-------|----------|
| "Authentication failed" | Verify your `INTERLYNK_SECURITY_TOKEN` is correct |
| "Product not found" | Check product name spelling and organization access |
| "Version not found" | Verify version ID or use `vers` command to list available versions |

### Docker with Local API

On macOS/Windows, use `host.docker.internal`:

```bash
export INTERLYNK_API_URL=http://host.docker.internal:3000/lynkapi
docker run -e INTERLYNK_SECURITY_TOKEN=$INTERLYNK_SECURITY_TOKEN \
  -e INTERLYNK_API_URL=$INTERLYNK_API_URL ...
```

On Linux, use `--network="host"`:

```bash
docker run --network="host" -e INTERLYNK_SECURITY_TOKEN=$INTERLYNK_SECURITY_TOKEN ...
```

## Other SBOM Open Source Tools

- [SBOM Assembler](https://github.com/interlynk-io/sbomasm) - Compose SBOMs from multiple parts
- [SBOM Quality Score](https://github.com/interlynk-io/sbomqs) - Evaluate SBOM quality and completeness
- [SBOM Search Tool](https://github.com/interlynk-io/sbomagr) - Grep-style semantic search in SBOMs
- [SBOM Explorer](https://github.com/interlynk-io/sbomex) - Discover and download public SBOMs

## Contact

- [Live Chat](https://www.interlynk.io/#hs-chat-open)
- [Email Us](mailto:hello@interlynk.io)
- [Report Issues](https://github.com/interlynk-io/pylynk/issues)
- [Follow on X](https://twitter.com/InterlynkIo)

## Stargazers

If you like this project, please support us by starring it.

[![Stargazers](https://starchart.cc/interlynk-io/pylynk.svg)](https://starchart.cc/interlynk-io/pylynk)

### Create products

```bash
pylynk prods create --name "my-app" --description "Customer application"
pylynk prods create --name "my-app" --output json
```

Returns the product ID and the backend-created `default`, `development`, and
`production` environments with their IDs. Existing `pylynk prods` still lists products.
API and permission errors exit nonzero. API-key creation requires the companion
backend update and an unscoped token with product-creation permission. Product-scoped
tokens cannot create new products. Older servers may return `HUMAN_USER_REQUIRED`.

### Create versions without an upload

```bash
pylynk vers create --prod "my-app" --ver "1.0.0"
pylynk vers create --prod "my-app" --env production --ver "1.0.0"
pylynk vers create --prod "my-app" --ver "1.0.0" --finalize
pylynk vers create --prod "my-app" --ver "1.0.0" --name "my-app-server" --kind application
pylynk vers create --envId ENV_ID --ver "1.0.0" --name "my-app" --output json
```

Environment defaults to `default`; the primary component defaults to the product
name and `application` kind. Creates a CycloneDX JSON SBOM and then its primary
component. New versions are drafts and immediately appear in `pylynk vers` and
can be selected by name for part attachment and component copying. Returns
version/SBOM, environment, and primary-component IDs. If primary
component creation fails, exits nonzero and prints the recoverable SBOM ID (also
in a JSON `partial` result). Do not blindly retry creation after a partial failure.
Pass `--finalize` to transition the new version from `draft` to `created` after
its primary component is successfully created. The output includes `lifecycle`.
Without this flag the version remains a draft. If finalization fails or its result
cannot be confirmed, the command exits nonzero and returns the created version,
environment, and primary-component IDs in a JSON `partial` result. Inspect that
version before retrying; do not recreate it. API callers can retry finalization
of a confirmed draft with `client.finalize_version(version_id)`.

A product ID identifies the container; an environment ID identifies a project;
a version ID identifies an SBOM. Names must resolve uniquely. Name and ID selectors
for the same target cannot be combined.

### Attach existing versions as parts

```bash
pylynk parts add --prod "my-app" --ver "1.0.0" --part-prod "shared-library" --part-ver "2.3.0"
pylynk parts add --prod "my-app" --env production --ver "1.0.0" --part-prod "shared-library" --part-env production --part-ver "2.3.0"
pylynk parts add --verId TARGET_VERSION_ID --partId SOURCE_VERSION_ID
```

Both `--env` and `--part-env` default to `default`. Both version labels must be
explicit: writes never select latest. `--partId` is the source version/SBOM ID,
not a product-container ID or part-link ID. The returned `partLinkId` identifies
the new relationship. Name and ID selection may be mixed for different targets.
Ambiguous names, self-links, and API errors fail with a nonzero exit status.

### Copy individual components

```bash
pylynk components copy --prod "my-app" --ver "1.0.0" --from-prod "reference-app" --from-ver "3.0.0" --component "openssl" --component-version "3.2.1"
pylynk components copy --prod "my-app" --env production --ver "1.0.0" --from-prod "reference-app" --from-env production --from-ver "3.0.0" --component "openssl"
pylynk components copy --verId TARGET_VERSION_ID --componentId COMPONENT_ID
pylynk components copy --prod "my-app" --ver "1.0.0" --from-verId SOURCE_VERSION_ID --component "openssl"
```

`--env` and `--from-env` default to `default`. Component names are exact matches;
`--component-version` is optional when the name is unique within the source version.
Ambiguous matches report candidates and do not write. Source searches exclude parts.

Creates an independent non-primary component with a new ID. Copies name, version,
kind, PURL, CPEs, internal flag, description, scope, copyright, group, license
expression, properties, checksums, and external URLs when present. Does not copy
source IDs, dependencies, VEX history, findings, suppliers, or other unsupported
metadata, and does not attach the source SBOM or synchronize later changes.
Returns source/new component IDs and target version ID. `--componentId` requires
a backend supporting component lookup without `sbomId`.

`vers create --kind` accepts supported component kinds only (listed in `--help`),
case-insensitively. Invalid kinds fail before any SBOM is created.

Duplicate version labels are rejected before creation by default. To deliberately
replace the direct version (the earlier version becomes an alternative), use:

```bash
pylynk vers create --prod "my-app" --ver "1.0.0" --replace
```

The companion backend serializes manual component creation within an environment
and rechecks duplicate version labels. If a competing request wins after the CLI's
preflight, creation exits nonzero and reports the new empty draft's recovery ID.
The backend update is required for this race protection and `--replace` support.

Repeated component copies are independent by default. Add `--check-duplicate` to
reject a copy when the target already directly contains the exact component name
and version (including its primary component; parts are excluded). Missing and
empty versions match. PURL and kind do not distinguish duplicates for this check.

```bash
pylynk components copy --prod "my-app" --ver "1.0.0" --componentId COMPONENT_ID --check-duplicate
```

The companion backend repeats this check under an environment lock so competing
checked copies cannot both succeed. Without the option, repeated copies are allowed.

The backend rejects self-links and indirect part cycles, including simultaneous
opposite links. Duplicate part attachments return a validation error.

## Local integration tests

CLI/API changes require a local integration run using `.env`:

```bash
.venv/bin/python tests/local_integration.py --run --env-file .env
```

The suite creates retained test resources on localhost and writes per-case JSON
and Markdown reports. See [setup, coverage, and limitations](docs/local-integration.md).
