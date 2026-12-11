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

"""Configuration management for PyLynk CLI."""

import os
import logging
from pylynk.constants import (
    DEFAULT_API_URL, ENV_API_URL, ENV_SECURITY_TOKEN, ENV_INCLUDE_CI_METADATA,
    DEFAULT_GATE_TIMEOUT
)
from pylynk.utils.ci_info import CIInfo


class Config:
    """Configuration container for PyLynk CLI."""

    def __init__(self, args):
        """
        Initialize configuration from command line arguments and environment.

        Args:
            args: Parsed command line arguments
        """
        # API configuration
        self.api_url = os.environ.get(ENV_API_URL, DEFAULT_API_URL)
        self.token = getattr(args, 'token', None) or os.environ.get(
            ENV_SECURITY_TOKEN)

        # Product/Version identifiers
        self.prod = getattr(args, 'prod', None)
        self.prod_id = None
        self.env_id = getattr(args, 'envId', None)
        self.env = getattr(args, 'env', None)
        self.ver_id = getattr(args, 'verId', None)
        self.ver = getattr(args, 'ver', None)

        # Subcommand - needed early to determine output behavior
        self.subcommand = getattr(args, 'subcommand', None)

        # Output options
        # For download command, 'out_file' is the file path; for others 'output' is the format
        if self.subcommand == 'download':
            self.output_file = getattr(args, 'out_file', None)
            self.output_format = 'json'  # download outputs raw SBOM
        else:
            self.output_file = None
            self.output_format = getattr(args, 'output', 'table')

        self.vuln = getattr(args, 'vuln', None)
        # Human-friendly time format for all commands with timestamps
        self.human_time = getattr(args, 'human_time', True)

        # Download options
        self.spec = getattr(args, 'spec', None)
        self.spec_version = getattr(args, 'spec_version', None)
        self.lite = getattr(args, 'lite', False)
        self.dont_package_sbom = getattr(args, 'dont_package_sbom', False)
        self.original = getattr(args, 'original', False)
        self.exclude_parts = getattr(args, 'exclude_parts', False)
        self.include_support_status = getattr(
            args, 'include_support_status', False)
        self.support_level_only = getattr(args, 'support_level_only', False)
        self.wait_for = getattr(args, 'wait_for', None)
        self.poll_interval = getattr(args, 'poll_interval', 10)
        self.poll_timeout = getattr(args, 'poll_timeout', 300)

        # Upload options
        self.retries = getattr(args, 'retries', 3)

        # Gate command options
        self.fail_on = getattr(args, 'fail_on', 'fail')
        self.gate_wait = getattr(args, 'wait', True)
        self.gate_timeout = getattr(args, 'timeout', DEFAULT_GATE_TIMEOUT)
        self.policy_name = getattr(args, 'policy_name', None)
        self.policy_id = getattr(args, 'policy_id', None)

        # Report command options
        self.report_type = getattr(args, 'report_type', None)
        self.include_license_text = getattr(args, 'include_license_text', False)
        if self.subcommand == 'report':
            self.output_file = getattr(args, 'output_file', None)

        # Vulns command options
        self.columns = getattr(args, 'columns', None)
        self.vuln_details = getattr(args, 'vuln_details', False)
        self.vex_details = getattr(args, 'vex_details', False)
        self.timestamp_details = getattr(args, 'timestamp_details', False)
        self.list_columns = getattr(args, 'list_columns', False)

        # VEX update command options
        self.vex_action = getattr(args, 'vex_action', None)
        self.vex_file = getattr(args, 'file', None)
        self.component_vuln_id = getattr(args, 'component_vuln_id', None)
        self.component_vuln_ids = getattr(args, 'component_vuln_ids', None)
        self.vuln_id = getattr(args, 'vuln_id', None)
        self.component = getattr(args, 'component', None)
        self.component_version = getattr(args, 'component_version', None)
        self.status = getattr(args, 'status', None)
        self.status_id = getattr(args, 'status_id', None)
        self.justification = getattr(args, 'justification', None)
        self.justification_id = getattr(args, 'justification_id', None)
        self.response = getattr(args, 'response', None)
        self.response_id = getattr(args, 'response_id', None)
        self.note = getattr(args, 'note', None)
        self.impact = getattr(args, 'impact', None)
        self.detail = getattr(args, 'detail', None)
        self.action = getattr(args, 'action', None)
        self.fixed_in = getattr(args, 'fixed_in', None)
        self.propagate_vex = getattr(args, 'propagate_vex', None)
        self.custom_fields_file = getattr(args, 'custom_fields_file', None)

        # Logging - must be set up before CI info extraction
        self.setup_logging(args)

        # CI/CD metadata - only for upload command
        self._extract_ci_info(args)

    def setup_logging(self, args):
        """Set up logging based on verbosity level."""
        if getattr(args, 'verbose', 0) == 0:
            logging.basicConfig(
                level=logging.ERROR,
                format='%(levelname)s: %(message)s'
            )
        else:
            logging.basicConfig(
                level=logging.DEBUG,
                format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
                datefmt='%Y-%m-%d %H:%M:%S'
            )
            # Suppress urllib3 connection pool debug messages
            logging.getLogger('urllib3.connectionpool').setLevel(logging.INFO)

    def _extract_ci_info(self, args):
        """Extract CI/CD environment information if enabled and for upload command only."""
        # Only extract CI info for upload command
        if self.subcommand != 'upload':
            self.ci_info = None
            logging.debug("CI metadata extraction skipped - only available for upload command")
            return
        
        # Check if CI metadata inclusion is enabled (default: True in CI environments)
        include_ci_metadata = os.environ.get(ENV_INCLUDE_CI_METADATA, 'auto').lower()
        
        # Auto-detect: include if we're in a CI environment
        if include_ci_metadata == 'auto':
            # Check if we're in any CI environment
            is_ci = (
                os.environ.get('CI') == 'true' or
                os.environ.get('GITHUB_ACTIONS') == 'true' or
                os.environ.get('BITBUCKET_BUILD_NUMBER') is not None
            )
            include_ci_metadata = is_ci
        else:
            include_ci_metadata = include_ci_metadata in ['true', '1', 'yes']
        
        if include_ci_metadata:
            try:
                self.ci_info = CIInfo()
            except Exception as e:
                logging.debug(f"Failed to extract CI information: {e}")
                self.ci_info = None
        else:
            self.ci_info = None
            logging.debug("CI metadata extraction disabled")

    def validate_token(self):
        """Validate that security token is present."""
        if not self.token:
            print("Security token not found")
            print(
                "Please set INTERLYNK_SECURITY_TOKEN environment variable or use --token parameter")
            return False
        logging.debug("Token found: %s...%s", self.token[:10] if len(self.token) > 10 else self.token,
                      self.token[-4:] if len(self.token) > 4 else "")
        return True
