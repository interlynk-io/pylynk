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


class VersionCreateTests(unittest.TestCase):
    def setUp(self):
        self.client = LynkAPIClient(SimpleNamespace())
        self.client.write_environment = Mock(return_value={'id': 'env'})

    def test_defaults_and_primary(self):
        self.client._write = Mock(side_effect=[{'id': 'sbom'}, {'id': 'component'}])
        result = self.client.create_version('1.0', product='app')
        self.client.write_environment.assert_called_once_with('app', None)
        self.assertEqual(result['versionId'], 'sbom')
        self.assertEqual(self.client._write.call_args.args[-1], {
            'sbomId': 'sbom', 'name': 'app', 'kind': 'application', 'version': '1.0', 'primary': True})

    def test_partial_failure(self):
        self.client._write = Mock(side_effect=[{'id': 'sbom'}, WriteError('denied')])
        with self.assertRaises(WriteError) as caught:
            self.client.create_version('1.0', product='app')
        self.assertEqual(caught.exception.partial['versionId'], 'sbom')

    def test_validation_before_writes(self):
        self.client._write = Mock()
        for kwargs in ({'environment_id': 'env'},
                       {'environment_id': 'env', 'product': 'app'},
                       {'product': 'app', 'name': ''}):
            with self.assertRaises(WriteError):
                self.client.create_version('1.0', **kwargs)
        self.client._write.assert_not_called()

    def test_parser(self):
        args = create_parser().parse_args(['vers', 'create', '--prod', 'app', '--ver', '1'])
        self.assertEqual(args.kind, 'application')
        self.assertIsNone(args.env)
        self.assertEqual(create_parser().parse_args(['vers', '--prod', 'app']).prod, 'app')

    def test_environment_defaults_and_pagination(self):
        client = LynkAPIClient(SimpleNamespace())
        client._make_request = Mock(side_effect=[
            {'data': {'organization': {'projectGroups': {'nodes': [{'id': 'other', 'name': 'app-other'}],
                'pageInfo': {'hasNextPage': True, 'endCursor': 'next'}}}}},
            {'data': {'organization': {'projectGroups': {'nodes': [{'id': 'p', 'name': 'app'}]}}}},
            {'data': {'organization': {'projectGroups': {'nodes': [{'projects': {
                'nodes': [{'id': 'env', 'name': 'default'}]}}]}}}}])
        self.assertEqual(client.write_environment('app')['id'], 'env')
        self.assertEqual(client._make_request.call_args_list[1].args[1]['after'], 'next')


class PartTests(unittest.TestCase):
    def setUp(self):
        self.client = LynkAPIClient(SimpleNamespace())
        self.client.write_environment = Mock(return_value={'id': 'env', 'sboms': [
            {'id': 'old', 'primaryComponent': {'version': '1'}},
            {'id': 'new', 'primaryComponent': {'version': '2'}}]})

    def test_explicit_version_and_default_env(self):
        self.assertEqual(self.client.write_version('app', version='1'), 'old')
        self.client.write_environment.assert_called_once_with('app', None)
        with self.assertRaises(WriteError):
            self.client.write_version('app')
        with self.assertRaises(WriteError):
            self.client.write_version('app', version='missing')
        with self.assertRaises(WriteError):
            self.client.write_version('app', version_id='id')

    def test_ambiguous_version(self):
        self.client.write_environment.return_value['sboms'].append(
            {'id': 'duplicate', 'primaryComponent': {'version': '1'}})
        with self.assertRaises(WriteError):
            self.client.write_version('app', version='1')

    def test_add_and_self_link(self):
        self.client._write = Mock(return_value={'id': 'link'})
        self.assertEqual(self.client.add_part('parent', 'child')['partLinkId'], 'link')
        self.assertEqual(self.client._write.call_args.args[-1],
                         {'parentSbomId': 'parent', 'partSbomId': 'child'})
        with self.assertRaises(WriteError):
            self.client.add_part('parent', 'parent')

    def test_cli_mixed_targets(self):
        args = create_parser().parse_args(['parts', 'add', '--prod', 'app', '--ver', '1', '--partId', 'child'])
        self.client.add_part = Mock(return_value={'partLinkId': 'link'})
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(create.execute(self.client, args), 0)
        self.client.add_part.assert_called_once_with('old', 'child')
