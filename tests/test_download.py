"""Regression coverage for downloads addressed by version ID alone."""
import base64
import contextlib
import io
from types import SimpleNamespace
import unittest
from unittest.mock import Mock

from pylynk.api.client import LynkAPIClient


class DownloadTests(unittest.TestCase):
    def setUp(self):
        self.client = LynkAPIClient(SimpleNamespace())
        self.client._make_request = Mock(return_value={'data': {'sbom': {'download': {
            'content': base64.b64encode(b'{"bomFormat":"CycloneDX"}').decode(),
            'contentType': 'application/json', 'filename': 'sbom.json',
        }}}})

    def test_version_id_alone_downloads_content(self):
        result = self.client.download_sbom(ver_id='version-id')
        self.assertEqual(result, ('{"bomFormat":"CycloneDX"}', 'application/json', 'sbom.json'))
        query, variables = self.client._make_request.call_args.args
        self.assertIn('$projectId: Uuid,', query)
        self.assertEqual(variables, {'sbomId': 'version-id'})

    def test_environment_constraint_and_original_are_preserved(self):
        self.client.download_sbom(env_id='environment-id', ver_id='version-id', original=True)
        self.assertEqual(self.client._make_request.call_args.args[1], {
            'projectId': 'environment-id', 'sbomId': 'version-id', 'original': True})

    def test_specification_version_is_sent_to_server(self):
        self.client.download_sbom(ver_id='version-id', spec='CycloneDX', spec_version='1.4')
        query, variables = self.client._make_request.call_args.args
        self.assertIn('specVersion: $specVersion', query)
        self.assertEqual(variables['specVersion'], '1.4')

    def test_unpackaged_response_is_plain_text(self):
        self.client._make_request.return_value['data']['sbom']['download']['content'] = '{"name":"Ω"}'
        result = self.client.download_sbom(ver_id='version-id', dont_package_sbom=True)
        self.assertEqual(result[0], '{"name":"Ω"}')

    def test_support_csv_response_is_plain_text(self):
        response = self.client._make_request.return_value['data']['sbom']['download']
        response.update(content='Name,Status\nfixture,supported\n', contentType='text/csv')
        result = self.client.download_sbom(ver_id='version-id', support_level_only=True)
        self.assertEqual(result[0], response['content'])
        self.assertEqual(result[1], 'text/csv')

    def test_invalid_encoded_content_is_an_operational_error(self):
        self.client._make_request.return_value['data']['sbom']['download']['content'] = 'not base64 Ω'
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(self.client.download_sbom(ver_id='version-id'), (None, None, None))

    def test_missing_version_fails_without_request(self):
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(self.client.download_sbom(env_id='environment-id'), (None, None, None))
        self.client._make_request.assert_not_called()

    def test_unknown_version_fails_without_content(self):
        self.client._make_request.return_value = {'data': {'sbom': None}}
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(self.client.download_sbom(ver_id='unknown-id'), (None, None, None))


if __name__ == '__main__':
    unittest.main()
