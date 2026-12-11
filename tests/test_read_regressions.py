"""Failure and selector regressions exercised by the local integration suite."""
import contextlib
import io
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock

from pylynk.api.client import LynkAPIClient
from pylynk.cli.commands import status, vulns, report, vex
from pylynk.cli.parser import create_parser
from pylynk.utils.config import Config


class ReadRegressionTests(unittest.TestCase):
    def setUp(self):
        self.config = Config(SimpleNamespace(prod='app', env='default', verId='exact-id', output='json'))
        self.client = LynkAPIClient(self.config)

    def test_explicit_version_is_resolved_without_latest_lookup(self):
        self.client._make_request = Mock(return_value={'data': {'sbom': {
            'id': 'exact-id', 'vulnRunStatus': 'FINISHED', 'project': {'id': 'env-id'}}}})
        self.client.resolve_product_env = Mock(side_effect=AssertionError('Must not select latest'))
        with contextlib.redirect_stdout(io.StringIO()) as output:
            self.assertEqual(status.execute(self.client, self.config), 0)
        self.assertEqual(self.config.ver_id, 'exact-id')
        self.assertEqual(self.config.env_id, 'env-id')
        self.assertEqual({row['STATUS'] for row in json.loads(output.getvalue())}, {'COMPLETED'})

    def test_unknown_explicit_id_is_not_replaced_by_latest(self):
        self.client._make_request = Mock(return_value={'data': {'sbom': None}})
        self.client.resolve_product_env = Mock(side_effect=AssertionError('Must not select latest'))
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(status.execute(self.client, self.config), 1)

    def test_vulnerability_page_failure_does_not_return_partial_success(self):
        first = {'data': {'sbom': {'vulns': {'nodes': [{'id': 'one'}], 'totalCount': 2,
                                           'pageInfo': {'hasNextPage': True, 'endCursor': 'next'}}}}}
        for second in ({'errors': [{'message': 'denied'}]}, {'data': None}, {'data': {'sbom': None}}):
            with self.subTest(second=second):
                self.client._make_request = Mock(side_effect=[first, second])
                self.assertIsNone(self.client.get_vulnerabilities('env', 'sbom'))
                self.assertEqual(self.client._make_request.call_args.args[1]['after'], 'next')

    def test_failed_vulnerability_read_exits_nonzero(self):
        self.client.resolve_version_id = Mock(return_value=True)
        self.client.get_vulnerabilities = Mock(return_value=None)
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(vulns.execute(self.client, self.config), 1)

    def test_name_based_vex_resolution_fails_on_page_error(self):
        self.client._make_request = Mock(return_value={'errors': [{'message': 'denied'}]})
        self.assertIsNone(self.client.resolve_component_vuln_id('env', 'sbom', 'CVE-2026-1234'))

    def test_report_respects_explicit_id(self):
        self.config.report_type = 'attribution'
        self.client.resolve_version_id = Mock(return_value=True)
        self.client.resolve_product_env = Mock(side_effect=AssertionError('Must not select latest'))
        self.client.get_attributions = Mock(return_value=[])
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(report.execute(self.client, self.config), 0)
        self.client.resolve_version_id.assert_called_once_with('exact-id')
        self.assertEqual(self.client.get_attributions.call_args.args, ('exact-id',))

    def test_support_export_flag_reaches_config(self):
        args = create_parser().parse_args(['download', '--verId', 'id', '--support-level-only'])
        self.assertTrue(Config(args).support_level_only)

    def test_malformed_bulk_rows_are_rejected_without_traceback(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'rows.json'
            for data in ([None], ['bad'], [1], {}):
                path.write_text(json.dumps(data))
                with self.subTest(data=data), contextlib.redirect_stdout(io.StringIO()):
                    self.assertIsNone(vex._read_rows_from_file(str(path)))

    def test_empty_bulk_file_does_not_report_success(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'rows.json'; path.write_text('[]')
            self.config.vex_file = str(path)
            self.config.prod = None
            self.client.bulk_update_component_vex = Mock()
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(vex._execute_bulk_update(self.client, self.config), 1)
            self.client.bulk_update_component_vex.assert_not_called()


if __name__ == '__main__':
    unittest.main()
