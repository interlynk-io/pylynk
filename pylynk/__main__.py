# Copyright 2025 Interlynk.io
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""Main entry point for PyLynk CLI."""

import sys
import os

# Add the parent directory to sys.path to enable imports
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from pylynk.cli.parser import create_parser
from pylynk.utils.config import Config
from pylynk.api.client import LynkAPIClient
from pylynk.utils.notices import print_notices
from pylynk.cli.commands import products, versions, status, upload, download, version, vulns, report, vex, gate


# Commands that address a version by --verId or by name, and the name
# combination each one accepts. gate requires an explicit --ver because the
# latest-version fallback is racy when parallel CI runs upload versions.
VERSION_TARGET_COMMANDS = {
    "download": {
        "names": "--prod <product> --env <environment> --ver <version>",
        "example": "pylynk download --prod 'my-product' --env 'default' --ver 'v1.0.0'",
        "resolved": lambda c: all([c.prod, c.env, c.ver]),
    },
    "gate": {
        "names": "--prod <product> --ver <version> [--env <environment>]",
        "example": "pylynk gate --prod 'my-product' --env 'default' --ver 'v1.0.0'",
        "resolved": lambda c: bool(c.prod and c.ver),
    },
}


def _require_version_target(subcommand, config):
    """Print usage and return False when the version target is incomplete."""
    spec = VERSION_TARGET_COMMANDS.get(subcommand)
    if spec is None or config.ver_id or spec["resolved"](config):
        return True

    print(f"Error: Missing required parameters for {subcommand}")
    print()
    print("Please provide either:")
    print("  --verId <version-id>")
    print("    OR")
    print(f"  {spec['names']}")
    print()
    print("Examples:")
    print(f"  pylynk {subcommand} --verId 'abc-123-def'")
    print(f"  {spec['example']}")
    print()
    print(f"For more information: pylynk {subcommand} --help")
    return False


def main():
    """Main function that serves as the entry point of the program."""
    # Parse command line arguments
    parser = create_parser()
    args = parser.parse_args()
    
    if args.subcommand == 'vers' and not getattr(args, 'write_action', None) and not args.prod:
        parser.error('vers requires --prod when listing versions')

    # Create configuration
    config = Config(args)
    
    # Create API client
    api_client = LynkAPIClient(config)
    
    # Version command doesn't need API initialization
    if args.subcommand == "version":
        from pylynk.cli.commands import version
        return version.execute(None, None)

    # Vulns --list-columns doesn't need API initialization
    if args.subcommand == "vulns" and getattr(config, 'list_columns', False):
        return vulns.execute(None, config)
    
    # All commands use minimal init + targeted queries
    if not api_client.initialize_minimal():
        return 1

    if not _require_version_target(args.subcommand, config):
        return 1

    # Maintenance windows and announcements, on stderr, before the command's
    # own work. Silent on any failure; PYLYNK_NO_NOTICES=1 skips the request.
    if args.subcommand:
        print_notices(api_client)

    if getattr(args, 'write_action', None):
        from pylynk.cli.commands import create
        return create.execute(api_client, args)

    # Execute the appropriate command
    exit_code = 0

    if args.subcommand == "prods":
        exit_code = products.execute(api_client, config)
    elif args.subcommand == "vers":
        exit_code = versions.execute(api_client, config)
    elif args.subcommand == "status":
        exit_code = status.execute(api_client, config)
    elif args.subcommand == "upload":
        exit_code = upload.execute(api_client, config, args.sbom)
    elif args.subcommand == "download":
        exit_code = download.execute(api_client, config)
    elif args.subcommand == "gate":
        exit_code = gate.execute(api_client, config)
    elif args.subcommand == "vulns":
        exit_code = vulns.execute(api_client, config)
    elif args.subcommand == "vex":
        exit_code = vex.execute(api_client, config)
    elif args.subcommand == "report":
        exit_code = report.execute(api_client, config)
    else:
        print("Error: No command specified")
        print()
        print("Available commands:")
        print("  prods      List products")
        print("  vers       List versions for a product")
        print("  status     Check SBOM processing status")
        print("  upload     Upload an SBOM")
        print("  download   Download an SBOM")
        print("  gate       Check the policy gate for an SBOM (CI/PR blocking)")
        print("  vulns      List vulnerabilities")
        print("  vex        Update VEX data")
        print("  report     Generate reports")
        print("  version    Show version information")
        print()
        print("For help: pylynk --help")
        print("For command help: pylynk <command> --help")
        exit_code = 1
    
    return exit_code


if __name__ == "__main__":
    sys.exit(main())