"""Upload must not treat a GraphQL failure in an HTTP 200 as success."""
import contextlib
import io
from types import SimpleNamespace
import tempfile
import unittest
from unittest.mock import Mock

from pylynk.api.client import LynkAPIClient


class UploadTests(unittest.TestCase):
    def test_http_200_requires_upload_payload_without_errors(self):
        client = LynkAPIClient(SimpleNamespace(prod='fixture', env='default', env_id=None,
                                               api_url='http://localhost/graphql', token='test', retries=0))
        with tempfile.NamedTemporaryFile() as file:
            for payload, expected in [({'errors': [{'message': 'denied'}]}, 1), ({'data': None}, 1),
                                      ({'data': {}}, 1), ({'data': {'sbomUpload': {'errors': ['bad']}}}, 1),
                                      ({'data': {'sbomUpload': {'errors': []}}}, 0)]:
                with self.subTest(payload=payload):
                    client._session.post = Mock(return_value=Mock(status_code=200, content=b'{}', json=Mock(return_value=payload)))
                    with contextlib.redirect_stdout(io.StringIO()):
                        self.assertEqual(client.upload_sbom(file.name), expected)


if __name__ == '__main__':
    unittest.main()
