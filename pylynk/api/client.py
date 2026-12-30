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

"""API client for interacting with Interlynk platform."""

import json
import logging
import base64
import time
import sys
import requests

from pylynk.constants import (
    API_TIMEOUT, NOTICES_TIMEOUT, DEFAULT_ENVIRONMENT,
    STATUS_NOT_STARTED, STATUS_IN_PROGRESS, STATUS_FINISHED,
    STATUS_COMPLETED, STATUS_UNKNOWN, STATUS_KEYS,
    GATE_STATUS_IN_PROGRESS, GATE_STATUS_ERROR, DEFAULT_GATE_POLL_INTERVAL
)
from pylynk.utils.validators import validate_file_exists, validate_boolean_flag, parse_boolean_flag
from pylynk.api.queries import SBOM_CONTEXT, PRODUCTS_TOTAL_COUNT, PRODUCTS_LIST, PRODUCTS_LIST_LITE, SBOM_DOWNLOAD, SBOM_DOWNLOAD_NEW, VULNS_LIST, ATTRIBUTIONS_QUERY, ATTRIBUTIONS_WITH_TEXT_QUERY, PRODUCT_BY_NAME, VEX_STATUSES_LIST, VEX_JUSTIFICATIONS_LIST, CDX_RESPONSES_LIST, SBOM_POLICY_GATE, PLATFORM_NOTICES
from pylynk.api.mutations import SBOM_UPLOAD, COMPONENT_VEX_UPDATE, COMPONENT_VEX_BULK_UPDATE


from pylynk.api.writes import WriteOperations


class LynkAPIClient(WriteOperations):
    """Client for interacting with Interlynk API."""

    def __init__(self, config):
        """
        Initialize API client with configuration.

        Args:
            config: Configuration object with API settings
        """
        self.config = config
        self._data = None
        self._products_count = None
        self._resolved_versions = None
        self._vex_option_nodes_cache = {}
        # One session, so the tens of sequential calls a `gate` run makes reuse
        # a connection instead of repeating the TCP and TLS handshake each time.
        self._session = requests.Session()
        self._api_call_stats = {
            'total_calls': 0,
            'total_time': 0.0,
            'total_bytes': 0,
            'calls': []
        }

    def initialize(self):
        """
        Initialize the API client by fetching initial data.

        Returns:
            bool: True if initialization successful, False otherwise
        """
        if not self.config.validate_token():
            return False

        # Fetch products count
        self._products_count = self._fetch_product_count()
        if not self._products_count or self._products_count.get('errors'):
            print("Error getting products count")
            print(
                "Possible problems: invalid security token, stale pylynk or invalid INTERLYNK_API_URL")
            return False

        # Fetch full context data
        self._data = self._fetch_context()
        if not self._data or self._data.get('errors'):
            print("Error getting Interlynk data")
            print(
                "Possible problems: invalid security token, stale pylynk or invalid INTERLYNK_API_URL")
            return False

        # Validate vuln flag if provided
        if not validate_boolean_flag(self.config.vuln, 'vuln'):
            return False

        return True

    def initialize_minimal(self):
        """
        Minimal initialization - only validate token.
        Used for operations that don't need full product data.

        Returns:
            bool: True if token is valid, False otherwise
        """
        if not self.config.validate_token():
            return False

        # Validate vuln flag if provided
        if not validate_boolean_flag(self.config.vuln, 'vuln'):
            return False

        return True

    def _get_headers(self):
        """
        Get headers for API requests including CI metadata if available.

        Returns:
            dict: Headers dictionary
        """
        headers = {"Authorization": f"Bearer {self.config.token}"}
        
        # Add CI metadata to headers if available
        if hasattr(self.config, 'ci_info') and self.config.ci_info:
            ci_metadata = self.config.ci_info.get_metadata()
            if ci_metadata:
                # Add as custom headers
                headers['X-CI-Provider'] = ci_metadata.get('ci_provider', 'unknown')
                
                # Add event information if available
                if 'event' in ci_metadata:
                    event_info = ci_metadata['event']
                    
                    # Add event type
                    if 'event_type' in event_info:
                        headers['X-Event-Type'] = event_info['event_type']
                    
                    # Add release tag if available
                    if 'release_tag' in event_info:
                        headers['X-Release-Tag'] = event_info['release_tag']
                    
                    # Add PR information if available
                    if 'number' in event_info:
                        headers['X-PR-Number'] = str(event_info['number'])
                    if 'url' in event_info:
                        headers['X-PR-URL'] = event_info['url']
                    if 'source_branch' in event_info:
                        headers['X-PR-Source-Branch'] = event_info['source_branch']
                    if 'target_branch' in event_info:
                        headers['X-PR-Target-Branch'] = event_info['target_branch']
                    if 'author' in event_info:
                        headers['X-PR-Author'] = event_info['author']
                
                # Add build information if available
                if 'build' in ci_metadata:
                    build_info = ci_metadata['build']
                    if 'build_url' in build_info:
                        headers['X-Build-URL'] = build_info['build_url']
                    if 'commit_sha' in build_info:
                        headers['X-Commit-SHA'] = build_info['commit_sha']
                
                # Add repository information if available
                if 'repository' in ci_metadata:
                    repo_info = ci_metadata['repository']
                    if 'url' in repo_info:
                        headers['X-Repository-URL'] = repo_info['url']
                
                # Log CI metadata in debug mode
                event_context = self.config.ci_info.get_event_context_string()
                if event_context:
                    logging.debug(f"CI Context: {event_context}")
                
                # Log the headers being sent (excluding auth token for security)
                logged_headers = {k: v for k, v in headers.items() if k != 'Authorization'}
                if logged_headers:
                    logging.debug("CI/CD Headers being sent:")
                    for header_name, header_value in sorted(logged_headers.items()):
                        if header_name.startswith('X-'):
                            logging.debug(f"  {header_name}: {header_value}")
        
        return headers
    
    def _make_request(self, query, variables=None, operation_name=None):
        """
        Make a GraphQL request to the API.

        Args:
            query (str): GraphQL query string
            variables (dict): Query variables
            operation_name (str): Operation name

        Returns:
            dict: Response data or None if error
        """
        headers = self._get_headers()

        request_data = {"query": query}
        if variables:
            request_data["variables"] = variables
        if operation_name:
            request_data["operationName"] = operation_name

        # Log query details in verbose mode
        variables_str = f", variables={json.dumps(variables)}" if variables else ""
        logging.debug("API Request: operation=%s, url=%s%s",
                      operation_name or "unnamed", self.config.api_url, variables_str)

        start_time = time.time()

        try:
            response = self._session.post(
                self.config.api_url,
                headers=headers,
                json=request_data,
                timeout=API_TIMEOUT
            )

            elapsed_time = time.time() - start_time
            response_size = len(response.content)

            # Log response details in one line
            logging.debug("API Response: status=%d, time=%.3fs, size=%s",
                          response.status_code, elapsed_time, self._format_size(response_size))

            # Track statistics
            self._api_call_stats['total_calls'] += 1
            self._api_call_stats['total_time'] += elapsed_time
            self._api_call_stats['total_bytes'] += response_size
            self._api_call_stats['calls'].append({
                'operation': operation_name or 'unnamed',
                'time': elapsed_time,
                'size': response_size,
                'status': response.status_code
            })

            if response.status_code == 200:
                response_data = response.json()
                if "errors" in response_data:
                    logging.error("GraphQL response contains errors:")
                    for error in response_data["errors"]:
                        logging.error(error["message"])
                return response_data

            logging.error("Request failed with status code: %s",
                          response.status_code)

        except requests.exceptions.RequestException as ex:
            elapsed_time = time.time() - start_time
            logging.error(
                "RequestException after %.3f seconds: %s", elapsed_time, ex)
        except json.JSONDecodeError as ex:
            logging.error("JSONDecodeError: %s", ex)

        return None

    def fetch_platform_notices(self):
        """
        Fetch the platform notices visible now.

        Unlike _make_request, a failure here is silent (debug log only) and
        the call is not counted in the API call stats: notices are a courtesy
        and must never change a command's output or result.

        Returns:
            dict: The platformNotices object ({serverTime, notices}), or None
        """
        try:
            response = self._session.post(
                self.config.api_url,
                headers=self._get_headers(),
                json={"query": PLATFORM_NOTICES, "operationName": "PlatformNotices"},
                timeout=NOTICES_TIMEOUT
            )
            if response.status_code != 200:
                logging.debug("Platform notices: status code %s", response.status_code)
                return None
            body = response.json()
            if not isinstance(body, dict) or body.get("errors"):
                logging.debug("Platform notices: GraphQL errors %s",
                              body.get("errors") if isinstance(body, dict) else body)
                return None
            notices = (body.get("data") or {}).get("platformNotices")
            return notices if isinstance(notices, dict) else None
        except Exception as ex:  # pylint: disable=broad-except
            logging.debug("Platform notices: request failed: %s", ex)
            return None

    def _format_size(self, size_bytes):
        """Format bytes to human readable string."""
        for unit in ['B', 'KB', 'MB', 'GB']:
            if size_bytes < 1024.0:
                return f"{size_bytes:.2f} {unit}"
            size_bytes /= 1024.0
        return f"{size_bytes:.2f} TB"

    def _fetch_product_count(self):
        """Fetch the total count of products."""
        return self._make_request(
            PRODUCTS_TOTAL_COUNT,
            operation_name="GetProductsCount"
        )

    def _fetch_context(self):
        """Fetch full context data including all products."""
        product_count = self._products_count.get('data', {}).get(
            'organization', {}).get('productNodes', {}).get('prodCount', 0)

        return self._make_request(
            PRODUCTS_LIST,
            variables={"first": product_count},
            operation_name="GetProducts"
        )

    def get_products(self):
        """
        Get list of all products.

        Returns:
            list: List of product dictionaries
        """
        if not self._data:
            return []

        prod_nodes = self._data['data']['organization']['productNodes']['products']
        prod_list = []

        for prod in prod_nodes:
            environments = prod['environments'].get('nodes', [])
            versions = sum(len(env['versions'])
                           for env in environments)
            prod_list.append({
                'name': prod['name'],
                'updatedAt': prod['updatedAt'],
                'id': prod['id'],
                'versions': versions
            })

        return prod_list

    def get_products_lite(self):
        """
        Get list of all products using a lightweight query.
        Only fetches fields needed for product listing.

        Returns:
            list: List of product dictionaries
        """
        # First get the count
        count_data = self._fetch_product_count()
        if not count_data or count_data.get('errors'):
            return []

        product_count = count_data.get('data', {}).get(
            'organization', {}).get('productNodes', {}).get('prodCount', 0)

        # Fetch with lite query
        result = self._make_request(
            PRODUCTS_LIST_LITE,
            variables={"first": product_count},
            operation_name="GetProductsLite"
        )

        if not result or result.get('errors'):
            return []

        prod_nodes = result['data']['organization']['productNodes']['products']
        prod_list = []

        for prod in prod_nodes:
            environments = prod['environments'].get('nodes', [])
            versions = sum(len(env['versions'])
                           for env in environments)
            prod_list.append({
                'name': prod['name'],
                'updatedAt': prod['updatedAt'],
                'id': prod['id'],
                'versions': versions
            })

        return prod_list

    def get_versions(self, prod_id, env_id):
        """
        Get versions for a specific product and environment.

        Args:
            prod_id (str): Product ID
            env_id (str): Environment ID

        Returns:
            list: List of version dictionaries
        """
        # Use resolved versions from targeted query if available
        if self._resolved_versions is not None:
            return self._resolved_versions

        # Fall back to full product data
        if self._data:
            prod_nodes = self._data['data']['organization']['productNodes']['products']
            for prod in prod_nodes:
                if prod['id'] == prod_id:
                    for env in prod['environments'].get('nodes', []):
                        if env['id'] == env_id:
                            return env['versions']

        return None

    def get_status(self, vuln_status):
        """
        Convert vulnerability status to full status dictionary.

        Args:
            vuln_status (str): Vulnerability scan status

        Returns:
            dict: Status dictionary with all status keys
        """
        result = {key: STATUS_UNKNOWN for key in STATUS_KEYS.values()}

        if vuln_status == STATUS_NOT_STARTED:
            for key in STATUS_KEYS.values():
                result[key] = STATUS_NOT_STARTED
        elif vuln_status == STATUS_IN_PROGRESS:
            result[STATUS_KEYS['VULN_SCAN']] = STATUS_IN_PROGRESS
            for key in [STATUS_KEYS['CHECKS'], STATUS_KEYS['POLICY'],
                        STATUS_KEYS['LABELING'], STATUS_KEYS['AUTOMATION']]:
                result[key] = STATUS_COMPLETED
        elif vuln_status == STATUS_FINISHED:
            for key in STATUS_KEYS.values():
                result[key] = STATUS_COMPLETED

        return result

    def download_sbom(self, env_id=None, ver_id=None, include_vulns=False,
                      spec=None, spec_version=None, lite=False,
                      dont_package_sbom=False, original=False,
                      exclude_parts=False, include_support_status=False,
                      support_level_only=False, require_completed=None,
                      poll_interval=10, poll_timeout=300):
        """
        Download an SBOM from the API.

        Args:
            env_id (str): Optional environment ID (projectId) to constrain the lookup
            ver_id (str): Version ID (sbomId) - required
            include_vulns (bool): Include vulnerabilities in download
            spec (str): SBOM specification (SPDX or CycloneDX)
            spec_version (str): SBOM specification version
            lite (bool): Download lite SBOM
            dont_package_sbom (bool): Don't package SBOM
            original (bool): Download original SBOM
            exclude_parts (bool): Exclude parts from SBOM
            include_support_status (bool): Include support status
            support_level_only (bool): Download support level only (CSV format)
            require_completed (list): Processing stages that must finish before download
            poll_interval (int): Seconds between polling attempts
            poll_timeout (int): Maximum seconds to wait for processing

        Returns:
            tuple: (content, content_type, filename) or (None, None, None) if error
        """
        # A version ID uniquely identifies the SBOM; names resolve to both IDs.
        if not ver_id:
            print('Error: Version ID is required for download')
            return None, None, None

        variables = {"sbomId": ver_id}
        if env_id:
            variables["projectId"] = env_id

        # Add optional parameters
        if include_vulns:
            variables["includeVulns"] = include_vulns
        if spec:
            variables["spec"] = spec
        if spec_version:
            variables["specVersion"] = spec_version
        if original:
            variables["original"] = original
        # Note: query uses dontPackageSbom: $package, so package should match dont_package_sbom
        if dont_package_sbom:
            variables["package"] = dont_package_sbom
        if lite:
            variables["lite"] = lite
        if exclude_parts:
            variables["excludeParts"] = exclude_parts
        if support_level_only:
            variables["supportLevelOnly"] = support_level_only
        if include_support_status:
            variables["includeSupportStatus"] = include_support_status
        if require_completed:
            variables["requireCompleted"] = require_completed

        logging.debug("Downloading SBOM with parameters: %s", variables)
        logging.debug("GraphQL Query for download:\n%s", SBOM_DOWNLOAD)
        logging.debug("Query variables: %s", json.dumps(variables, indent=2))

        start_wait = time.time()

        while True:
            response_data = self._make_request(
                SBOM_DOWNLOAD, variables, operation_name="downloadSbom")

            if not response_data:
                return None, None, None

            if "errors" in response_data:
                return None, None, None

            data = response_data.get('data')
            if not data:
                print('Error: No data returned from API')
                return None, None, None

            sbom_data = data.get('sbom')
            if not sbom_data:
                print('Error: SBOM not found - check product, environment, and version')
                return None, None, None

            sbom = sbom_data.get('download', {})

            if not sbom:
                print('No SBOM matched with the given criteria')
                return None, None, None

            # Check if processing stages are still pending
            ready = sbom.get('ready', True)
            if not ready and require_completed:
                elapsed = time.time() - start_wait
                if elapsed >= poll_timeout:
                    print(f'Timeout: processing not finished after {int(elapsed)}s')
                    status = sbom.get('processingStatus', {})
                    if status:
                        print(f'  automation: {status.get("automation", "unknown")}, '
                              f'vuln_scan: {status.get("vulnScan", "unknown")}, '
                              f'policy_scan: {status.get("policyScan", "unknown")}')
                    return None, None, None

                status = sbom.get('processingStatus', {})
                status_parts = []
                if status:
                    status_parts = [
                        f'automation={status.get("automation", "?")}',
                        f'vuln_scan={status.get("vulnScan", "?")}',
                        f'policy_scan={status.get("policyScan", "?")}',
                    ]
                logging.info("Processing not ready (%s), retrying in %ds... [%d/%ds]",
                             ", ".join(status_parts), poll_interval,
                             int(elapsed), poll_timeout)
                print(f'Waiting for processing to complete ({", ".join(status_parts)})... '
                      f'[{int(elapsed)}/{poll_timeout}s]')
                time.sleep(poll_interval)
                continue

            # Content is available
            b64data = sbom.get('content')
            if not b64data:
                print('Error: No content in download response')
                return None, None, None

            content_type = sbom.get('contentType', 'application/json')
            filename = sbom.get('filename', 'sbom.json')

            # Unpackaged exports are returned as plain text by the API.
            if dont_package_sbom or support_level_only:
                return b64data, content_type, filename
            try:
                decoded_content = base64.b64decode(b64data, validate=True)
                content = decoded_content.decode('utf-8')
            except (ValueError, UnicodeError) as exc:
                print(f'Error: Invalid encoded download content: {exc}')
                return None, None, None

            # Log download details
            decoded_size = len(decoded_content)
            compression_ratio = (1 - decoded_size / len(b64data)
                                 ) * 100 if b64data else 0
            logging.debug('Download completed: base64_size=%s, decoded_size=%s, compression=%.2f%%, content_type=%s',
                          self._format_size(
                              len(b64data)), self._format_size(decoded_size),
                          compression_ratio, content_type)

            return content, content_type, filename

    def upload_sbom(self, sbom_file):
        """
        Upload an SBOM to the API using available identifiers with retry logic.

        Args:
            sbom_file (str): Path to SBOM file

        Returns:
            int: 0 if successful, 1 if error
        """
        if not validate_file_exists(sbom_file):
            return 1

        # Get file size for logging
        import os
        file_size = os.path.getsize(sbom_file)

        # Build variables based on what's available
        variables = {"doc": None}

        # Add project group (product) identifiers
        if hasattr(self.config, 'prod_id') and self.config.prod_id:
            variables["projectGroupId"] = self.config.prod_id
        elif self.config.prod:
            # Trim the product name before sending to API
            variables["projectGroupName"] = self.config.prod.strip()

        # Add project (environment) identifiers
        if self.config.env_id:
            variables["projectId"] = self.config.env_id
        elif self.config.env:
            # Lowercase and trim the environment name before sending to API
            variables["projectName"] = self.config.env.strip().lower()

        logging.debug("Upload Request: operation=uploadSbom, url=%s, variables=%s, file=%s, size=%s",
                      self.config.api_url,
                      {k: v for k, v in variables.items() if k != "doc"},
                      sbom_file,
                      self._format_size(file_size))

        headers = self._get_headers()
        
        # Log summary of CI headers if present
        ci_headers = {k: v for k, v in headers.items() if k.startswith('X-') and k != 'Authorization'}
        if ci_headers:
            logging.debug(f"Including {len(ci_headers)} CI/CD metadata headers in upload request")

        operations = json.dumps({
            "query": SBOM_UPLOAD,
            "variables": variables
        })
        map_data = json.dumps({"0": ["variables.doc"]})

        form_data = {
            "operations": operations,
            "map": map_data
        }

        # Get number of retries from config (default to 3)
        max_retries = getattr(self.config, 'retries', 3)

        for attempt in range(max_retries + 1):
            start_time = time.time()

            try:
                with open(sbom_file, 'rb') as sbom:
                    files_map = {'0': sbom}
                    response = self._session.post(
                        self.config.api_url,
                        headers=headers,
                        data=form_data,
                        files=files_map,
                        timeout=API_TIMEOUT
                    )

                    elapsed_time = time.time() - start_time
                    response_size = len(response.content)

                    # Log response details
                    upload_speed = file_size / elapsed_time if elapsed_time > 0 else 0
                    logging.debug("Upload Response: status=%d, time=%.3fs, size=%s, speed=%s/s, attempt=%d/%d",
                                  response.status_code, elapsed_time, self._format_size(
                                      response_size),
                                  self._format_size(upload_speed), attempt + 1, max_retries + 1)

                    if response.status_code == 200:
                        resp_json = response.json()
                        data = resp_json.get('data') if isinstance(resp_json, dict) else None
                        payload = data.get('sbomUpload') if isinstance(data, dict) else None
                        errors = resp_json.get('errors') if isinstance(resp_json, dict) else None
                        if errors or not isinstance(payload, dict):
                            print(f"Error uploading sbom: {errors or 'Missing upload result'}")
                            return 1
                        if payload.get('errors'):
                            print(f"Error uploading sbom: {payload['errors']}")
                            return 1
                        print('Uploaded successfully')
                        return 0

                    # Don't retry on authentication errors
                    if response.status_code == 401:
                        print(
                            "Authentication failed. Please check your INTERLYNK_SECURITY_TOKEN")
                        logging.debug("Token used: %s...%s", self.config.token[:10] if self.config.token else "None",
                                      self.config.token[-4:] if self.config.token else "")
                        return 1

                    # For other errors, log and maybe retry
                    logging.error("Error uploading sbom: %d",
                                  response.status_code)
                    try:
                        error_data = response.json()
                        if 'errors' in error_data:
                            for error in error_data['errors']:
                                print(f"Error: {error.get('message', error)}")
                    except:
                        # If response is not JSON, try to print text
                        if response.text:
                            print(f"Response: {response.text}")

                    # Don't retry on client errors (4xx) except rate limiting
                    if 400 <= response.status_code < 500 and response.status_code != 429:
                        return 1

            except requests.exceptions.RequestException as ex:
                elapsed_time = time.time() - start_time
                logging.error("RequestException after %.3f seconds: %s (attempt %d/%d)",
                              elapsed_time, ex, attempt + 1, max_retries + 1)
            except FileNotFoundError as ex:
                logging.error("FileNotFoundError: %s", ex)
                return 1  # Don't retry file not found errors

            # If this wasn't the last attempt, sleep before retrying
            if attempt < max_retries:
                # Exponential backoff: 1s, 2s, 4s
                backoff_time = (2 ** attempt) * 1
                logging.info("Retrying upload in %d seconds...", backoff_time)
                time.sleep(backoff_time)

        print(f"Upload failed after {max_retries + 1} attempts")
        return 1

    def resolve_identifiers(self):
        """
        Resolve product, environment, and version identifiers.

        Returns:
            bool: True if all required identifiers resolved, False otherwise
        """
        # Resolve product
        if self.config.prod or getattr(self.config, 'prod_id', None):
            if not self._resolve_product():
                print('Product not found')
                return False

        # Resolve environment (if product is set)
        if self.config.prod:
            if not self._resolve_environment():
                print('Environment not found')
                return False

        # Resolve version (if needed)
        if self.config.ver or self.config.ver_id:
            if not self._resolve_version():
                print('Version not found')
                return False

        return True

    def _resolve_product(self):
        """Resolve product name and ID."""
        if not self._data:
            # No data available, can't resolve
            return self.config.prod and getattr(self.config, 'prod_id', None)

        nodes = self._data.get('data', {}).get('organization', {}).get(
            'productNodes', {}).get('products', [])

        # Check if prod_id exists and resolve if needed
        prod_id = getattr(self.config, 'prod_id', None)
        if not prod_id and self.config.prod:
            self.config.prod_id = next(
                (node['id'] for node in nodes if node['name'] == self.config.prod), None)

        # Check if prod exists and resolve if needed
        if not self.config.prod and prod_id:
            self.config.prod = next(
                (node['name'] for node in nodes if node['id'] == prod_id), None)

        return self.config.prod and getattr(self.config, 'prod_id', None)

    def _resolve_environment(self):
        """Resolve environment name and ID."""
        if not self._data:
            # No data available, can't resolve
            return self.config.env and self.config.env_id

        env = self.config.env or DEFAULT_ENVIRONMENT

        # For pre-configured environments, use case-insensitive comparison
        if env.lower() in ['default', 'development', 'production']:
            env = env.lower()

        for product in self._data.get('data', {}).get('organization', {}).get(
                'productNodes', {}).get('products', []):
            if product['id'] == getattr(self.config, 'prod_id', None):
                env_nodes = product.get('environments', {}).get('nodes', [])
                if not self.config.env_id:
                    self.config.env_id = next(
                        (env_node['id'] for env_node in env_nodes
                         if env_node.get('name') == env), None)

                if not self.config.env:
                    self.config.env = next(
                        (env_node['name'] for env_node in env_nodes
                         if env_node.get('id') == self.config.env_id), None)
                break

        return self.config.env and self.config.env_id

    def _resolve_version(self):
        """Resolve version name and ID."""
        if not self._data:
            # No data available, can't resolve
            return self.config.ver_id is not None

        for product in self._data.get('data', {}).get('organization', {}).get(
                'productNodes', {}).get('products', []):
            if product['id'] == getattr(self.config, 'prod_id', None):
                for env in product['environments'].get('nodes', []):
                    if env['id'] == self.config.env_id:
                        for ver in env['versions']:
                            pc = ver.get('primaryComponent', {})

                            if not self.config.ver_id and pc.get('version') == self.config.ver:
                                self.config.ver_id = ver['id']
                                self.config.ver_status = ver.get(
                                    'vulnRunStatus', '')

                            if not self.config.ver and ver['id'] == self.config.ver_id:
                                self.config.ver = pc.get('version', '')
                                self.config.ver_status = ver.get(
                                    'vulnRunStatus', '')
                        break
                break

        return self.config.ver_id is not None

    def _iter_vulnerability_pages(self, project_id, sbom_id, page_size=100):
        """Yield each page of vulnerabilities via cursor pagination."""
        after = None
        while True:
            variables = {
                'projectId': project_id,
                'sbomId': sbom_id,
                'first': page_size,
                'after': after,
            }
            result = self._make_request(VULNS_LIST, variables, 'GetVulnProductDetails')
            data = (result or {}).get('data') or {}
            vulns_page = (data.get('sbom') or {}).get('vulns')
            if not result or result.get('errors') or not isinstance(vulns_page, dict):
                yield None
                return
            yield vulns_page
            page_info = vulns_page.get('pageInfo') or {}
            if not page_info.get('hasNextPage'):
                return
            next_cursor = page_info.get('endCursor')
            if not next_cursor or next_cursor == after:
                yield None
                return
            after = next_cursor

    def get_vulnerabilities(self, project_id, sbom_id, limit=None, page_size=100):
        """
        Get vulnerabilities for a specific SBOM, paginating through all pages.

        Args:
            project_id (str): Project/Environment ID
            sbom_id (str): SBOM/Version ID
            limit (int): Optional cap on returned nodes (None = fetch all)
            page_size (int): Page size per GraphQL request

        Returns:
            dict: {'nodes': [...], 'totalCount': N}, or None on request failure
        """
        all_nodes = []
        total_count = 0
        any_page = False
        for page in self._iter_vulnerability_pages(project_id, sbom_id, page_size):
            if page is None:
                return None
            any_page = True
            total_count = page.get('totalCount', total_count)
            all_nodes.extend(page.get('nodes', []))
            if limit and len(all_nodes) >= limit:
                all_nodes = all_nodes[:limit]
                break
        if not any_page:
            return None
        return {'nodes': all_nodes, 'totalCount': total_count}

    _VEX_OPTION_QUERIES = {
        'status': (VEX_STATUSES_LIST, 'vexStatuses', 'GetVexStatuses'),
        'justification': (VEX_JUSTIFICATIONS_LIST, 'vexJustifications', 'GetVexJustifications'),
        'response': (CDX_RESPONSES_LIST, 'cdxResponses', 'GetCdxResponses'),
    }

    def _fetch_vex_option_nodes(self, option_type):
        """Return the raw list of option nodes for a VEX option type."""
        if option_type not in self._VEX_OPTION_QUERIES:
            return []
        if option_type in self._vex_option_nodes_cache:
            return self._vex_option_nodes_cache[option_type]
        query, root_key, operation_name = self._VEX_OPTION_QUERIES[option_type]
        result = self._make_request(query, operation_name=operation_name)
        if not result or result.get('errors'):
            return []
        option_data = result.get('data', {}).get(root_key, [])
        nodes = option_data.get('nodes', []) if isinstance(option_data, dict) else option_data
        self._vex_option_nodes_cache[option_type] = nodes
        return nodes

    def resolve_vex_option_id(self, option_type, name):
        """
        Resolve a VEX option name to its API ID.

        Args:
            option_type (str): One of status, justification, response
            name (str): Option name to resolve

        Returns:
            str: Matching option ID, or None if not found
        """
        if not name:
            return None
        nodes = self._fetch_vex_option_nodes(option_type)
        normalized_name = self._normalize_lookup_name(name)
        matched = next(
            (node for node in nodes
             if self._normalize_lookup_name(node.get('name')) == normalized_name),
            None
        )
        return matched.get('id') if matched else None

    def list_vex_option_names(self, option_type):
        """Return all known names for a VEX option type."""
        return [
            node.get('name')
            for node in self._fetch_vex_option_nodes(option_type)
            if node.get('name')
        ]

    def resolve_component_vuln_id(self, project_id, sbom_id, vuln_id,
                                  component_name=None, component_version=None):
        """
        Resolve a component vulnerability by vulnerability and component names.

        Args:
            project_id (str): Environment ID
            sbom_id (str): SBOM/version ID
            vuln_id (str): CVE or vulnerability ID
            component_name (str): Optional component name
            component_version (str): Optional component version

        Returns:
            str: Component vulnerability ID, or None if not uniquely resolved
        """
        normalized_vuln = self._normalize_lookup_name(vuln_id)
        normalized_component = self._normalize_lookup_name(component_name)
        normalized_version = self._normalize_lookup_name(component_version)

        matches = []
        for page in self._iter_vulnerability_pages(project_id, sbom_id):
            if page is None:
                return None
            for node in page.get('nodes', []):
                vuln = node.get('vuln') or {}
                aliases = [vuln.get('nvdAliasId'), vuln.get('vulnId'), vuln.get('id')]
                normalized_aliases = [
                    self._normalize_lookup_name(alias)
                    for alias in aliases
                    if alias
                ]
                if normalized_vuln not in normalized_aliases:
                    continue

                component = node.get('component') or {}
                if normalized_component and self._normalize_lookup_name(component.get('name')) != normalized_component:
                    continue
                if normalized_version and self._normalize_lookup_name(component.get('version')) != normalized_version:
                    continue

                matches.append(node)
                if len(matches) > 1:
                    break
            if len(matches) > 1:
                break

        if len(matches) == 1:
            return matches[0].get('id')

        if len(matches) > 1:
            print("Error: More than one component vulnerability matched. Add --component and --component-version, or use --component-vuln-id.")
        else:
            print("Error: Could not find a matching component vulnerability.")
        return None

    def update_component_vex(self, variables):
        """
        Update VEX data for one component vulnerability.

        Args:
            variables (dict): GraphQL variables for componentVexUpdate

        Returns:
            dict: Mutation payload, or None on request failure
        """
        result = self._make_request(
            COMPONENT_VEX_UPDATE,
            variables=variables,
            operation_name="UpdateCompVulnVex"
        )
        if not result or result.get('errors'):
            return None
        return result.get('data', {}).get('componentVexUpdate')

    def bulk_update_component_vex(self, variables):
        """
        Update VEX data for multiple component vulnerabilities.

        Args:
            variables (dict): GraphQL variables for componentVexBulkUpdate

        Returns:
            dict: Mutation payload, or None on request failure
        """
        result = self._make_request(
            COMPONENT_VEX_BULK_UPDATE,
            variables=variables,
            operation_name="UpdateBulkCompVex"
        )
        if not result or result.get('errors'):
            return None
        return result.get('data', {}).get('componentVexBulkUpdate')

    def _normalize_lookup_name(self, value):
        """Normalize names for forgiving CLI lookups."""
        if value is None:
            return ''
        return str(value).strip().lower().replace('-', '_').replace(' ', '_')

    def get_attributions(self, sbom_id, page_size=500, include_license_text=False):
        """
        Get all attribution data for a specific SBOM, handling pagination.

        Args:
            sbom_id (str): SBOM/Version ID
            page_size (int): Number of results per page
            include_license_text (bool): Include full license text in response

        Returns:
            list: All attribution nodes, or None if error
        """
        query = ATTRIBUTIONS_WITH_TEXT_QUERY if include_license_text else ATTRIBUTIONS_QUERY
        all_nodes = []
        cursor = None

        while True:
            variables = {
                'sbomId': sbom_id,
                'first': page_size,
            }
            if cursor:
                variables['after'] = cursor

            result = self._make_request(
                query, variables, 'GetAttributionsData')

            if not result or 'errors' in result:
                return None

            attributions = (result.get('data') or {}).get('attributions')
            if not isinstance(attributions, dict):
                return None
            nodes = attributions.get('nodes', [])
            all_nodes.extend(nodes)

            page_info = attributions.get('pageInfo', {})
            if page_info.get('hasNextPage'):
                next_cursor = page_info.get('endCursor')
                if not next_cursor or next_cursor == cursor:
                    return None
                cursor = next_cursor
            else:
                break

        logging.debug("Fetched %d attribution nodes for sbom %s", len(all_nodes), sbom_id)
        return all_nodes

    def resolve_version_id(self, sbom_id):
        """Resolve the exact SBOM and its environment; never select latest."""
        result = self._make_request(SBOM_CONTEXT, {'sbomId': sbom_id}, 'GetSbomContext')
        if not result or result.get('errors'):
            return False
        sbom = ((result.get('data') or {}).get('sbom') or {})
        if sbom.get('id') != sbom_id or not (sbom.get('project') or {}).get('id'):
            return False
        self.config.ver_id = sbom_id
        self.config.env_id = sbom['project']['id']
        self.config.ver_status = sbom.get('vulnRunStatus', '')
        return True

    def resolve_product_env(self, prod_name, env_name=None, ver_name=None):
        """
        Resolve product, environment, and optionally version using a targeted API query.
        Avoids fetching all products.

        Also stores the resolved environment's versions in self._resolved_versions
        for use by get_versions().

        Args:
            prod_name (str): Product name
            env_name (str): Environment name (defaults to 'default')
            ver_name (str): Version name to resolve (optional)

        Returns:
            bool: True if resolved successfully, False otherwise
        """
        if not env_name:
            env_name = DEFAULT_ENVIRONMENT
            print(f"No environment specified, using default environment: '{env_name}'", file=sys.stderr)
        env_name = env_name.lower()

        result = self._make_request(
            PRODUCT_BY_NAME,
            variables={'name': prod_name, 'first': 10},
            operation_name='GetProductByName'
        )

        if not result or result.get('errors'):
            return False

        products = result.get('data', {}).get('organization', {}).get(
            'productNodes', {}).get('products', [])

        # Find exact name match
        product = next((p for p in products if p['name'] == prod_name), None)
        if not product:
            return False

        self.config.prod_id = product['id']

        # Find environment
        env_nodes = product.get('environments', {}).get('nodes', [])
        env = next(
            (e for e in env_nodes
             if e.get('name', '').lower() == env_name),
            None
        )
        if not env:
            return False

        self.config.env_id = env['id']
        if not self.config.env:
            self.config.env = env.get('name', env_name)

        # Store versions for later use by get_versions()
        self._resolved_versions = env.get('versions', [])

        # Resolve version: by name if provided, otherwise pick latest by createdAt
        if ver_name:
            for ver in self._resolved_versions:
                pc = ver.get('primaryComponent', {})
                if pc and pc.get('version') == ver_name:
                    self.config.ver_id = ver['id']
                    self.config.ver_status = ver.get('vulnRunStatus', '')
                    break
            if not self.config.ver_id:
                return False
        elif self._resolved_versions:
            latest = max(self._resolved_versions,
                         key=lambda v: v.get('createdAt', ''))
            self.config.ver_id = latest['id']
            self.config.ver_status = latest.get('vulnRunStatus', '')
            ver_display = latest.get('primaryComponent', {}).get('version', latest['id'])
            print(f"No version specified, using latest version: {ver_display}", file=sys.stderr)

        return True

    def _wait_for_next_poll(self, deadline, poll_interval, describe):
        """
        Sleep until the next poll is due, or report that the deadline has passed.

        Holds the deadline arithmetic shared by the polling loops below.

        Args:
            deadline (float): time.time() timestamp to give up at (None = do not wait)
            poll_interval (int): Seconds between attempts
            describe (callable): Given the whole seconds left, returns the line to print

        Returns:
            bool: True if it waited and the caller should retry, False if out of time
        """
        remaining = (deadline - time.time()) if deadline else 0
        if remaining <= 0:
            return False

        print(describe(int(remaining)))
        time.sleep(min(poll_interval, remaining))
        return True

    def resolve_version_with_retry(self, prod_name, env_name, ver_name,
                                   deadline=None,
                                   poll_interval=DEFAULT_GATE_POLL_INTERVAL):
        """
        Resolve product/environment/version, retrying until the version appears.

        SBOM upload is fully asynchronous - the version record is created by a
        background job after the upload request returns - so a gate command run
        right after upload must wait for the version to exist.

        Args:
            prod_name (str): Product name
            env_name (str): Environment name
            ver_name (str): Version name (required - no latest-version fallback)
            deadline (float): time.time() timestamp to give up at
                              (None = single attempt)
            poll_interval (int): Seconds between attempts

        Returns:
            bool: True if resolved (config.ver_id is set), False on timeout
        """
        attempt = 0
        while True:
            attempt += 1
            if self.resolve_product_env(prod_name, env_name, ver_name):
                return True

            if not self._wait_for_next_poll(
                    deadline, poll_interval,
                    lambda left, n=attempt: f'Version {ver_name!r} not found yet (attempt {n}), '
                                            f'retrying in {poll_interval}s... [{left}s left]'):
                return False

            # Reset partial resolution state before retrying
            self.config.ver_id = None

    def get_policy_gate(self, sbom_id, fail_on='fail', policy_id=None,
                        policy_name=None):
        """
        Fetch the aggregate policy gate verdict for an SBOM.

        Args:
            sbom_id (str): SBOM (version) ID
            fail_on (str): Lowest severity that blocks - 'fail' or 'warn'
            policy_id (str): Optional active policy ID to gate on
            policy_name (str): Optional active policy name to gate on

        Returns:
            dict: Gate payload (status, counts, violatingPolicies, ...) or None on error
        """
        result = self._make_request(
            SBOM_POLICY_GATE,
            variables={
                'sbomId': sbom_id,
                # failOn is a GraphQL enum: FAIL / WARN
                'failOn': fail_on.upper(),
                'policyId': policy_id,
                'policyName': policy_name,
            },
            operation_name='GetSbomPolicyGate'
        )

        if not result:
            return None
        if result.get('errors'):
            for error in result['errors']:
                print(f"Error: {error.get('message', 'GraphQL request failed')}")
            return None

        gate = (result.get('data') or {}).get('sbomPolicyGate')
        if not gate:
            print('Error: SBOM not found - check product, environment, and version')
            return None

        return gate

    def wait_for_policy_gate(self, sbom_id, fail_on='fail', deadline=None,
                             poll_interval=DEFAULT_GATE_POLL_INTERVAL,
                             policy_id=None, policy_name=None):
        """
        Poll the policy gate until it reaches a terminal status or the deadline.

        Polls while the gate reports IN_PROGRESS or ERROR. ERROR is usually the
        transient window where a superseding scan interrupted a running one;
        if it persists until the deadline the caller treats it as indeterminate.

        Args:
            sbom_id (str): SBOM (version) ID
            fail_on (str): Lowest severity that blocks - 'fail' or 'warn'
            deadline (float): time.time() timestamp to give up at (None = single check)
            poll_interval (int): Seconds between polls
            policy_id (str): Optional active policy ID to gate on
            policy_name (str): Optional active policy name to gate on

        Returns:
            dict: Last gate payload seen (never None unless the query itself fails)
        """
        while True:
            gate = self.get_policy_gate(
                sbom_id,
                fail_on,
                policy_id=policy_id,
                policy_name=policy_name,
            )
            if gate is None:
                return None

            status = gate.get('status')
            if status not in (GATE_STATUS_IN_PROGRESS, GATE_STATUS_ERROR):
                return gate

            if not self._wait_for_next_poll(
                    deadline, poll_interval,
                    lambda left, g=gate, st=status: f'Policy scan {st.lower().replace("_", " ")} '
                                                    f'(run: {g.get("policyRunStatus", "?")}), '
                                                    f'retrying in {poll_interval}s... [{left}s left]'):
                return gate

    def print_api_summary(self):
        """Print summary of API calls made during the session."""
        if self._api_call_stats['total_calls'] == 0:
            return

        avg_time = self._api_call_stats['total_time'] / \
            self._api_call_stats['total_calls']
        avg_size = self._api_call_stats['total_bytes'] / \
            self._api_call_stats['total_calls']

        logging.debug("API Summary: calls=%d, total_time=%.3fs, total_data=%s, avg_time=%.3fs, avg_size=%s",
                      self._api_call_stats['total_calls'],
                      self._api_call_stats['total_time'],
                      self._format_size(self._api_call_stats['total_bytes']),
                      avg_time,
                      self._format_size(avg_size))

        # Log individual calls
        for i, call in enumerate(self._api_call_stats['calls'], 1):
            logging.debug("  Call %d: operation=%s, time=%.3fs, size=%s, status=%d",
                          i, call['operation'], call['time'],
                          self._format_size(call['size']), call['status'])
