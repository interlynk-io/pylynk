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

"""Platform notices (maintenance windows and announcements) printed on stderr."""

import datetime
import logging
import os
import re
import sys

from pylynk.constants import ENV_NO_NOTICES

HIDE_HINT = f"  (set {ENV_NO_NOTICES}=1 to hide notices)"

# Fixed English names, so the text does not depend on the locale (%a/%b do).
_DAYS = ['Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat', 'Sun']
_MONTHS = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun',
           'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec']

_FRACTION = re.compile(r'\.\d+')


def notices_disabled():
    """Return True when PYLYNK_NO_NOTICES=1 turns notices off."""
    return os.environ.get(ENV_NO_NOTICES) == '1'


def _parse_time(value):
    """Parse an ISO 8601 time into an aware UTC datetime (None if missing or invalid)."""
    if not isinstance(value, str) or not value:
        return None
    text = _FRACTION.sub('', value.strip(), count=1)
    if text.endswith(('Z', 'z')):
        text = text[:-1] + '+00:00'
    try:
        parsed = datetime.datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=datetime.timezone.utc)
    return parsed.astimezone(datetime.timezone.utc)


def _day(moment):
    """`Tue 30 Dec 2026` (day of month without a leading zero)."""
    return f"{_DAYS[moment.weekday()]} {moment.day} {_MONTHS[moment.month - 1]} {moment.year}"


def format_window(starts_at, ends_at):
    """`Tue 30 Dec 2026, 14:00–16:00 UTC`, or across UTC days with ` – ` between full dates."""
    if _day(starts_at) == _day(ends_at):
        return f"{_day(starts_at)}, {starts_at:%H:%M}\u2013{ends_at:%H:%M} UTC"
    return f"{_day(starts_at)}, {starts_at:%H:%M} \u2013 {_day(ends_at)}, {ends_at:%H:%M} UTC"


def format_countdown(seconds):
    """`2d 3h`, `3h 12m`, `12m` or `less than a minute`, in whole minutes rounded down."""
    total_minutes = int(seconds // 60)
    if total_minutes < 1:
        return "less than a minute"
    days, rest = divmod(total_minutes, 24 * 60)
    hours, minutes = divmod(rest, 60)
    if days:
        return f"{days}d {hours}h"
    if hours:
        return f"{hours}h {minutes}m"
    return f"{minutes}m"


def _description_lines(description):
    """The description's lines, each indented two spaces."""
    if not isinstance(description, str) or not description.strip():
        return []
    return [f"  {line}".rstrip() for line in description.strip('\n').splitlines()]


def _kind(notice):
    typename = notice.get('__typename')
    if typename == 'MaintenanceNotice' or notice.get('kind') == 'MAINTENANCE':
        return 'maintenance'
    if typename == 'Announcement' or notice.get('kind') == 'ANNOUNCEMENT':
        return 'announcement'
    return None


def _format_maintenance(notice, now):
    starts_at = _parse_time(notice.get('startsAt'))
    ends_at = _parse_time(notice.get('endsAt'))
    if starts_at is None or ends_at is None:
        return None
    window = format_window(starts_at, ends_at)

    if notice.get('status') == 'CANCELLED':
        return [f"! Cancelled: scheduled maintenance {window}"]
    if notice.get('status') != 'PUBLISHED':
        return None

    if now < starts_at:
        when = f"starts in {format_countdown((starts_at - now).total_seconds())}"
    elif now < ends_at:
        when = f"in progress, ends in {format_countdown((ends_at - now).total_seconds())}"
    else:
        return None  # Already over.
    return [f"! Scheduled maintenance: {window} ({when})"] + _description_lines(notice.get('description'))


def _format_announcement(notice):
    if notice.get('status') != 'PUBLISHED':
        return None
    title = notice.get('title')
    title = title.strip() if isinstance(title, str) else ''
    lines = [f"! {title or 'Announcement'}"] + _description_lines(notice.get('description'))
    link = notice.get('linkUrl')
    if isinstance(link, str) and link.strip():
        lines.append(f"  {link.strip()}")
    return lines


def format_notices(payload):
    """
    Turn a platformNotices payload into the lines pylynk prints.

    Notices keep the API's order. A notice that can't be formatted (unknown
    kind, missing times) is skipped. Returns [] when nothing is printable;
    otherwise the hint line and an empty line follow the last notice.

    Args:
        payload (dict): {serverTime, notices} from the platformNotices query

    Returns:
        list: Lines to print, without newlines
    """
    if not isinstance(payload, dict):
        return []
    now = _parse_time(payload.get('serverTime'))
    notices = payload.get('notices')
    if now is None or not isinstance(notices, list):
        return []

    lines = []
    for notice in notices:
        if not isinstance(notice, dict):
            continue
        try:
            kind = _kind(notice)
            if kind == 'maintenance':
                formatted = _format_maintenance(notice, now)
            elif kind == 'announcement':
                formatted = _format_announcement(notice)
            else:
                formatted = None
        except Exception as ex:  # pylint: disable=broad-except
            logging.debug("Platform notices: skipping notice %s: %s", notice.get('id'), ex)
            formatted = None
        if formatted:
            lines.extend(formatted)

    if not lines:
        return []
    return lines + [HIDE_HINT, ""]


def print_notices(api_client, stream=None):
    """
    Fetch platform notices and print them on stderr.

    Sends no request when PYLYNK_NO_NOTICES=1. Never raises and prints
    nothing when the fetch or the formatting fails.
    """
    if notices_disabled():
        return
    try:
        lines = format_notices(api_client.fetch_platform_notices())
        if not lines:
            return
        out = stream or sys.stderr
        out.write("\n".join(lines) + "\n")
        out.flush()
    except Exception as ex:  # pylint: disable=broad-except
        logging.debug("Platform notices: not printed: %s", ex)
