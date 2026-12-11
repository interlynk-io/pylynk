"""Creation commands use mocked API responses; no live writes."""
import contextlib
import io
import unittest
from unittest.mock import Mock
from types import SimpleNamespace
from pylynk.api.client import LynkAPIClient
from pylynk.api.writes import WriteError
from pylynk.cli.parser import create_parser
from pylynk.cli.commands import create


class ProductCreateTests(unittest.TestCase):
    def setUp(self):
        self.client = LynkAPIClient(SimpleNamespace())

    def test_create_product(self):
        self.client._make_request = Mock(return_value={'data': {'projectGroupCreate': {
            'projectGroup': {'id': 'p', 'name': 'app'}, 'errors': []}}})
        self.assertEqual(self.client.create_product('app')['id'], 'p')
        self.assertEqual(self.client._make_request.call_args.args[1], {'input': {'name': 'app'}})

    def test_errors(self):
        for response in (None, {'errors': [{'message': 'denied'}]},
                         {'data': {'projectGroupCreate': {'errors': ['duplicate']}}},
                         {'data': {'projectGroupCreate': {'projectGroup': None}}}):
            self.client._make_request = Mock(return_value=response)
            with self.assertRaises(WriteError):
                self.client.create_product('app')

    def test_cli_and_listing_compatibility(self):
        parser = create_parser()
        self.assertIsNone(parser.parse_args(['prods']).write_action)
        args = parser.parse_args(['prods', 'create', '--name', 'app', '--output', 'json'])
        self.client.create_product = Mock(side_effect=WriteError('denied'))
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(create.execute(self.client, args), 1)
