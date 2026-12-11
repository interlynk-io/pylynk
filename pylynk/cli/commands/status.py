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

"""Status command implementation."""

from pylynk.formatters.json_formatter import format_json
from pylynk.formatters.table_formatter import format_status_table
from pylynk.constants import STATUS_COLUMNS, DEFAULT_STATUS_COLUMNS


def execute(api_client, config):
    """
    Execute the status command.

    Args:
        api_client: Initialized API client
        config: Configuration object

    Returns:
        int: Exit code (0 for success, 1 for error)
    """
    resolved = (api_client.resolve_version_id(config.ver_id) if config.ver_id else
                api_client.resolve_product_env(config.prod, config.env, config.ver))
    if not resolved:
        print('Could not resolve product, environment, or version')
        return 1

    # Get status based on version's vulnerability status
    status = api_client.get_status(getattr(config, 'ver_status', ''))

    if not status:
        print('Failed to fetch status for the version')
        return 1

    # Transform raw dict data to formatted list of rows
    formatted_status = _format_status_data(status)

    # Output based on format
    output_format = getattr(config, 'output_format', 'table')

    if output_format == 'json':
        format_json(formatted_status)
    else:
        format_status_table(formatted_status)

    return 0


def _format_status_data(status):
    """
    Transform raw status dictionary into formatted rows.

    Args:
        status (dict): Status dictionary with action keys and status values

    Returns:
        list: List of dictionaries with column headers as keys
    """
    formatted = []
    for key, value in status.items():
        row = {
            STATUS_COLUMNS['action_key']['header']: key,
            STATUS_COLUMNS['status']['header']: value
        }
        formatted.append(row)
    return formatted
