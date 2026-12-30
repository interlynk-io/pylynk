"""Platform notices: formatting, the opt-out, and silent failure (pylynk#104)."""
import contextlib
import io
import json
import os
import sys
import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch

import requests

from pylynk import __main__ as cli
from pylynk.api.client import LynkAPIClient
from pylynk.utils.notices import HIDE_HINT, format_countdown, format_notices, print_notices

NOW = '2026-12-30T10:48:00Z'
HINT_LINES = [HIDE_HINT, '']


def maintenance(starts_at='2026-12-30T14:00:00Z', ends_at='2026-12-30T16:00:00Z',
                status='PUBLISHED', description='Upgrading the database.'):
    return {'__typename': 'MaintenanceNotice', 'id': 'm', 'kind': 'MAINTENANCE', 'status': status,
            'description': description, 'startsAt': starts_at, 'endsAt': ends_at}


def announcement(title='New reports', link_url='https://interlynk.io/news', description='Try them.'):
    return {'__typename': 'Announcement', 'id': 'a', 'kind': 'ANNOUNCEMENT', 'status': 'PUBLISHED',
            'description': description, 'title': title, 'linkUrl': link_url}


def lines(*notices, server_time=NOW):
    return format_notices({'serverTime': server_time, 'notices': list(notices)})


class FormatTests(unittest.TestCase):
    def test_upcoming_maintenance(self):
        self.assertEqual(lines(maintenance()), [
            '! Scheduled maintenance: Wed 30 Dec 2026, 14:00\u201316:00 UTC (starts in 3h 12m)',
            '  Upgrading the database.'] + HINT_LINES)

    def test_in_progress_maintenance(self):
        notice = maintenance(starts_at='2026-12-30T10:18:00Z', ends_at='2026-12-30T11:48:00Z')
        self.assertEqual(lines(notice)[0],
                         '! Scheduled maintenance: Wed 30 Dec 2026, 10:18\u201311:48 UTC (in progress, ends in 1h 0m)')

    def test_window_across_utc_days(self):
        notice = maintenance(starts_at='2026-12-30T23:00:00Z', ends_at='2026-12-31T01:00:00Z')
        self.assertEqual(lines(notice)[0], '! Scheduled maintenance: '
                         'Wed 30 Dec 2026, 23:00 \u2013 Thu 31 Dec 2026, 01:00 UTC (starts in 12h 12m)')

    def test_day_of_month_has_no_leading_zero(self):
        notice = maintenance(starts_at='2027-01-05T14:00:00.000Z', ends_at='2027-01-05T16:00:00+00:00')
        self.assertIn('Tue 5 Jan 2027, 14:00\u201316:00 UTC', lines(notice)[0])

    def test_times_with_an_offset_are_shown_in_utc(self):
        notice = maintenance(starts_at='2026-12-30T19:30:00+05:30', ends_at='2026-12-30T21:30:00+05:30')
        self.assertIn('Wed 30 Dec 2026, 14:00\u201316:00 UTC', lines(notice)[0])

    def test_countdown_bands(self):
        for seconds, text in ((2 * 86400 + 3 * 3600 + 59 * 60, '2d 3h'), (86400, '1d 0h'),
                              (3 * 3600 + 12 * 60 + 59, '3h 12m'), (3600, '1h 0m'),
                              (12 * 60 + 59, '12m'), (60, '1m'), (59, 'less than a minute'),
                              (0, 'less than a minute')):
            with self.subTest(seconds=seconds):
                self.assertEqual(format_countdown(seconds), text)

    def test_countdown_uses_server_time(self):
        notice = maintenance(starts_at='2030-01-01T00:00:00Z', ends_at='2030-01-01T01:00:00Z')
        header = lines(notice, server_time='2029-12-31T23:47:30Z')[0]
        self.assertTrue(header.endswith('(starts in 12m)'), header)

    def test_cancelled_maintenance_is_one_line(self):
        self.assertEqual(lines(maintenance(status='CANCELLED')), [
            '! Cancelled: scheduled maintenance Wed 30 Dec 2026, 14:00\u201316:00 UTC'] + HINT_LINES)

    def test_announcement(self):
        self.assertEqual(lines(announcement()), [
            '! New reports', '  Try them.', '  https://interlynk.io/news'] + HINT_LINES)

    def test_announcement_without_title_or_link(self):
        self.assertEqual(lines(announcement(title=None, link_url=None)),
                         ['! Announcement', '  Try them.'] + HINT_LINES)

    def test_multi_line_description(self):
        notice = maintenance(description='First line.\nSecond line.')
        self.assertEqual(lines(notice)[1:3], ['  First line.', '  Second line.'])

    def test_hint_once_after_last_notice_in_api_order(self):
        output = lines(announcement(), maintenance())
        self.assertEqual(output[0], '! New reports')
        self.assertTrue(output[3].startswith('! Scheduled maintenance:'))
        self.assertEqual(output.count(HIDE_HINT), 1)
        self.assertEqual(output[-2:], HINT_LINES)

    def test_nothing_without_notices(self):
        self.assertEqual(lines(), [])

    def test_unformattable_notices_are_skipped(self):
        broken = [maintenance(starts_at=None), maintenance(ends_at='not a time'),
                  {'__typename': 'Unknown', 'status': 'PUBLISHED'}, 'not a notice',
                  maintenance(status='DRAFT')]
        self.assertEqual(lines(*broken), [])
        self.assertEqual(lines(*broken, announcement())[0], '! New reports')

    def test_malformed_payloads_print_nothing(self):
        for payload in (None, [], {}, {'serverTime': NOW}, {'serverTime': 'x', 'notices': [announcement()]},
                        {'serverTime': NOW, 'notices': 'x'}):
            with self.subTest(payload=payload):
                self.assertEqual(format_notices(payload), [])


def response(status=200, body=None, json_error=None):
    reply = Mock(status_code=status)
    reply.json = Mock(side_effect=json_error) if json_error else Mock(return_value=body)
    return reply


OK_BODY = {'data': {'platformNotices': {'serverTime': NOW, 'notices': [announcement()]}}}


class FetchTests(unittest.TestCase):
    def setUp(self):
        self.client = LynkAPIClient(SimpleNamespace(api_url='http://api.test/lynkapi', token='tok'))
        self.client._session.post = Mock(return_value=response(body=OK_BODY))

    def run_print(self):
        stderr = io.StringIO()
        with contextlib.redirect_stdout(io.StringIO()) as stdout, self.assertNoLogs(level='INFO'):
            print_notices(self.client, stream=stderr)
        self.assertEqual(stdout.getvalue(), '')
        return stderr.getvalue()

    def test_prints_notices_on_the_stream(self):
        self.assertEqual(self.run_print(), '! New reports\n  Try them.\n  https://interlynk.io/news\n'
                                           f'{HIDE_HINT}\n\n')

    def test_one_request_with_usual_headers_and_short_timeout(self):
        self.run_print()
        self.client._session.post.assert_called_once()
        call = self.client._session.post.call_args
        self.assertEqual(call.args[0], 'http://api.test/lynkapi')
        self.assertEqual(call.kwargs['headers']['Authorization'], 'Bearer tok')
        self.assertEqual(call.kwargs['timeout'], 5)
        self.assertIn('platformNotices', call.kwargs['json']['query'])

    def test_not_counted_in_api_call_stats(self):
        self.run_print()
        self.assertEqual(self.client._api_call_stats['total_calls'], 0)

    def test_opt_out_sends_no_request(self):
        with patch.dict(os.environ, {'PYLYNK_NO_NOTICES': '1'}):
            self.assertEqual(self.run_print(), '')
        self.client._session.post.assert_not_called()

    def test_failures_print_nothing(self):
        failures = {
            'network error': Mock(side_effect=requests.exceptions.ConnectionError('refused')),
            'timeout': Mock(side_effect=requests.exceptions.Timeout('slow')),
            'non-200': Mock(return_value=response(status=500, body=OK_BODY)),
            'graphql errors': Mock(return_value=response(body={'errors': [{'message': 'boom'}]})),
            'bad json': Mock(return_value=response(json_error=json.JSONDecodeError('bad', '', 0))),
            'json not an object': Mock(return_value=response(body=['x'])),
            'no data': Mock(return_value=response(body={'data': None})),
            'bad fields': Mock(return_value=response(body={'data': {'platformNotices': {'notices': 3}}})),
        }
        for name, post in failures.items():
            with self.subTest(name):
                self.client._session.post = post
                self.assertEqual(self.run_print(), '')


class CommandWiringTests(unittest.TestCase):
    """main() prints notices once, before the command, and keeps its exit code."""

    def run_main(self, argv, post, env=None):
        environ = {'INTERLYNK_SECURITY_TOKEN': 'tok', 'INTERLYNK_API_URL': 'http://api.test/lynkapi'}
        environ.update(env or {})
        stdout, stderr = io.StringIO(), io.StringIO()
        with patch.dict(os.environ, environ), patch.object(sys, 'argv', ['pylynk'] + argv), \
                patch('requests.Session.post', post), \
                patch.object(cli.products, 'execute', side_effect=lambda *_: print('[]') or 0) as prods, \
                contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            code = cli.main()
        return code, stdout.getvalue(), stderr.getvalue(), prods

    def test_api_command_prints_notices_on_stderr_only(self):
        post = Mock(return_value=response(body=OK_BODY))
        code, stdout, stderr, _ = self.run_main(['prods', '--output', 'json'], post)
        self.assertEqual((code, stdout), (0, '[]\n'))
        self.assertTrue(stderr.startswith('! New reports\n'))
        post.assert_called_once()

    def test_failure_keeps_output_and_exit_code(self):
        for failure in (Mock(side_effect=requests.exceptions.Timeout('slow')),
                        Mock(return_value=response(status=502))):
            with self.subTest(failure=failure):
                code, stdout, stderr, prods = self.run_main(['prods', '--output', 'json'], failure)
                self.assertEqual((code, stdout, stderr), (0, '[]\n', ''))
                prods.assert_called_once()

    def test_opt_out_sends_no_request(self):
        post = Mock(return_value=response(body=OK_BODY))
        code, _, stderr, _ = self.run_main(['prods'], post, env={'PYLYNK_NO_NOTICES': '1'})
        self.assertEqual((code, stderr), (0, ''))
        post.assert_not_called()

    def test_commands_without_api_send_no_request(self):
        for argv in (['version'], ['vulns', '--list-columns']):
            with self.subTest(argv=argv):
                post = Mock(return_value=response(body=OK_BODY))
                self.run_main(argv, post)
                post.assert_not_called()

    def test_missing_token_sends_no_request(self):
        post = Mock(return_value=response(body=OK_BODY))
        code, _, _, _ = self.run_main(['prods'], post, env={'INTERLYNK_SECURITY_TOKEN': ''})
        self.assertEqual(code, 1)
        post.assert_not_called()


if __name__ == '__main__':
    unittest.main()
