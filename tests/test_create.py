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
        self.client.write_versions = Mock(return_value=[])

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
            {'data': {'projectGroup': {'projects': {
                'nodes': [{'id': 'env', 'name': 'default'}]}}}}])
        self.assertEqual(client.write_environment('app')['id'], 'env')
        self.assertEqual(client._make_request.call_args_list[1].args[1]['after'], 'next')


class PartTests(unittest.TestCase):
    def setUp(self):
        self.client = LynkAPIClient(SimpleNamespace())
        self.client.write_environment = Mock(return_value={'id': 'env'})
        self.client.write_versions = Mock(return_value=[])
        self.client.write_versions = Mock(return_value=[
            {'id': 'old', 'primaryComponent': {'version': '1'}},
            {'id': 'new', 'primaryComponent': {'version': '2'}}])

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
        self.client.write_versions.return_value.append(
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


class ComponentCopyTests(unittest.TestCase):
    def setUp(self):
        self.client = LynkAPIClient(SimpleNamespace())
        self.source = {'id': 'source', 'name': 'openssl', 'version': '3', 'kind': 'library',
                       'primary': True, 'internal': False, 'licensesExp': 'MIT',
                       'checksums': [{'alg': 'SHA-256', 'content': 'hash'}],
                       'externalUrls': [{'name': 'website', 'url': 'https://example.com'}]}
        self.client._write = Mock(return_value={'id': 'copy'})

    def test_copy_by_id_preserves_metadata_and_clears_primary(self):
        self.client._read = Mock(return_value={'component': self.source})
        result = self.client.copy_component('target', component_id='source')
        self.assertEqual(result['componentId'], 'copy')
        inputs = self.client._write.call_args.args[-1]
        self.assertFalse(inputs['primary'])
        self.assertFalse(inputs['internal'])
        self.assertEqual(inputs['licenses'], {'licensesExp': 'MIT'})
        self.assertEqual(inputs['checksums'], [{'alg': 'SHA_256', 'content': 'hash'}])
        self.assertNotIn('id', inputs)

    def test_names_and_ambiguity(self):
        other = dict(self.source, id='other', version='2')
        self.client._connection = Mock(return_value=[self.source, other])
        with self.assertRaises(WriteError):
            self.client.copy_component('target', source_version_id='sbom', name='openssl')
        self.client._write.assert_not_called()
        self.client.copy_component('target', source_version_id='sbom', name='openssl', version='3')
        self.assertEqual(self.client._write.call_args.args[-1]['version'], '3')

    def test_invalid_source(self):
        self.client._read = Mock(return_value={'component': None})
        with self.assertRaises(WriteError):
            self.client.copy_component('target', component_id='missing')
        self.client._write.assert_not_called()

    def test_cli_conflicts_and_defaults(self):
        parser = create_parser()
        args = parser.parse_args(['components', 'copy', '--prod', 'app', '--ver', '1',
                                  '--from-prod', 'reference', '--from-ver', '2', '--component', 'openssl'])
        self.client.write_version = Mock(side_effect=['target', 'source'])
        self.client.copy_component = Mock(return_value={'componentId': 'new'})
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(create.execute(self.client, args), 0)
        self.assertEqual(self.client.write_version.call_args_list[1].args, ('reference', None, '2', None))
        args = parser.parse_args(['components', 'copy', '--verId', 'target',
                                  '--componentId', 'c', '--from-prod', 'conflict'])
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(create.execute(self.client, args), 1)


class WriteFailureTests(unittest.TestCase):
    def test_mutation_failures_never_report_success(self):
        client = LynkAPIClient(SimpleNamespace())
        client.write_versions = Mock(return_value=[])
        for field, invoke in (
            ('sbomCreate', lambda: client.create_version('1', environment_id='env', name='app')),
            ('sbomPartCreate', lambda: client.add_part('target', 'source')),
            ('componentCreate', lambda: client.copy_component('target', component_id='source')),
        ):
            client._read = Mock(return_value={'component': {'id': 'source', 'name': 'lib', 'kind': 'library'}})
            for response in (None, {'errors': [{'message': 'Invalid ID'}]},
                             {'data': {field: {'errors': ['Permission denied']}}}):
                with self.subTest(field=field, response=response):
                    client._make_request = Mock(return_value=response)
                    with self.assertRaises(WriteError):
                        invoke()

    def test_cli_partial_result_contains_recoverable_id(self):
        import json
        client = Mock()
        client.create_version.side_effect = WriteError('Primary creation failed', {'versionId': 'saved'})
        args = create_parser().parse_args(['vers', 'create', '--prod', 'app', '--ver', '1', '--output', 'json'])
        output, error = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(output), contextlib.redirect_stderr(error):
            self.assertEqual(create.execute(client, args), 1)
        self.assertEqual(json.loads(output.getvalue())['partial']['versionId'], 'saved')
        self.assertIn('Primary creation failed', error.getvalue())

    def test_main_dispatches_all_write_commands(self):
        from unittest.mock import patch
        from pylynk.__main__ import main
        commands = [
            ['prods', 'create', '--name', 'app'],
            ['vers', 'create', '--prod', 'app', '--ver', '1'],
            ['parts', 'add', '--verId', 'target', '--partId', 'source'],
            ['components', 'copy', '--verId', 'target', '--componentId', 'source'],
        ]
        for command in commands:
            with self.subTest(command=command), patch('sys.argv', ['pylynk'] + command), \
                    patch('pylynk.__main__.LynkAPIClient') as client_type, \
                    patch('pylynk.cli.commands.create.execute', return_value=0) as execute:
                client_type.return_value.initialize_minimal.return_value = True
                self.assertEqual(main(), 0)
                execute.assert_called_once()

    def test_component_search_paginates_before_deciding_uniqueness(self):
        client = LynkAPIClient(SimpleNamespace())
        component = {'id': 'one', 'name': 'lib', 'kind': 'library'}
        client._make_request = Mock(side_effect=[
            {'data': {'sbom': {'components': {'nodes': [component],
                'pageInfo': {'hasNextPage': True, 'endCursor': 'next'}}}}},
            {'data': {'sbom': {'components': {'nodes': [dict(component, id='two')]}}}},
        ])
        client._write = Mock()
        with self.assertRaises(WriteError):
            client.copy_component('target', source_version_id='source', name='lib')
        client._write.assert_not_called()


class DraftVersionTests(unittest.TestCase):
    def test_paginated_drafts_resolve_by_name(self):
        client = LynkAPIClient(SimpleNamespace())
        client.write_environment = Mock(return_value={'id': 'env'})
        client._make_request = Mock(side_effect=[
            {'data': {'project': {'sbomVersions': {
                'nodes': [{'id': 'old', 'lifecycle': 'archived', 'primaryComponent': {'version': '1'}}],
                'pageInfo': {'hasNextPage': True, 'endCursor': 'next'}}}}},
            {'data': {'project': {'sbomVersions': {
                'nodes': [{'id': 'draft', 'lifecycle': 'draft', 'primaryComponent': {'version': '1'}}],
                'pageInfo': {'hasNextPage': False}}}}}])
        self.assertEqual(client.write_version('app', version='1'), 'draft')
        self.assertEqual(client._make_request.call_args.args[1]['after'], 'next')

    def test_listing_includes_created_drafts(self):
        from pylynk.cli.commands import versions
        import json
        client = Mock()
        client.write_environment.return_value = {'id': 'env'}
        client.write_versions.return_value = [{'id': 'draft', 'primaryComponent': {'name': 'app', 'version': '1'}}]
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            result = versions.execute(client, SimpleNamespace(prod='app', env=None, output_format='json'))
        self.assertEqual(result, 0)
        self.assertIn('draft', output.getvalue())
        self.assertIsInstance(json.loads(output.getvalue()), list)
        client.write_environment.assert_called_once_with('app', None)
        client.write_versions.assert_called_once_with('env')


class FinalizeVersionTests(unittest.TestCase):
    def setUp(self):
        self.client = LynkAPIClient(SimpleNamespace())
        self.client.write_environment = Mock(return_value={'id': 'env'})
        self.client.write_versions = Mock(return_value=[])

    def test_finalizes_only_after_primary_component_is_created(self):
        self.client._write = Mock(side_effect=[
            {'id': 'sbom'}, {'id': 'primary'}, {'id': 'sbom', 'lifecycle': 'created'}])
        result = self.client.create_version('1', product='app', finalize=True)
        self.assertEqual(result['lifecycle'], 'created')
        self.assertEqual([call.args[1] for call in self.client._write.call_args_list],
                         ['CreateVersion', 'CreateComponent', 'FinalizeVersion'])
        self.assertEqual(self.client._write.call_args.args[-1], {'id': 'sbom', 'created': True})

    def test_default_remains_draft(self):
        self.client._write = Mock(side_effect=[{'id': 'sbom'}, {'id': 'primary'}])
        self.assertEqual(self.client.create_version('1', product='app')['lifecycle'], 'draft')
        self.assertEqual(self.client._write.call_count, 2)

    def test_primary_failure_never_finalizes(self):
        self.client._write = Mock(side_effect=[{'id': 'sbom'}, WriteError('component denied')])
        self.client.finalize_version = Mock()
        with self.assertRaises(WriteError):
            self.client.create_version('1', product='app', finalize=True)
        self.client.finalize_version.assert_not_called()

    def test_finalize_failure_retains_all_created_identifiers(self):
        self.client._write = Mock(side_effect=[{'id': 'sbom'}, {'id': 'primary'}, WriteError('denied')])
        with self.assertRaises(WriteError) as caught:
            self.client.create_version('1', product='app', finalize=True)
        self.assertEqual(caught.exception.partial, {
            'versionId': 'sbom', 'environmentId': 'env', 'primaryComponentId': 'primary', 'version': '1'})
        self.assertIn('finalization was not confirmed', str(caught.exception))

    def test_api_errors_and_unconfirmed_lifecycle(self):
        for response in (None, {'errors': [{'message': 'denied'}]},
                         {'data': {'sbomUpdate': {'errors': ['not a draft']}}},
                         {'data': {'sbomUpdate': {'sbom': {'id': 'sbom', 'lifecycle': 'draft'}}}}):
            with self.subTest(response=response):
                self.client._make_request = Mock(return_value=response)
                with self.assertRaises(WriteError):
                    self.client.finalize_version('sbom')

    def test_cli_flag_is_opt_in_and_forwarded(self):
        parser = create_parser()
        command = ['vers', 'create', '--prod', 'app', '--ver', '1']
        self.assertFalse(parser.parse_args(command).finalize)
        args = parser.parse_args(command + ['--finalize'])
        self.client.create_version = Mock(return_value={'lifecycle': 'created'})
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(create.execute(self.client, args), 0)
        self.assertTrue(self.client.create_version.call_args.kwargs['finalize'])


class ComponentKindTests(unittest.TestCase):
    def test_invalid_kind_has_no_api_side_effects(self):
        client = LynkAPIClient(SimpleNamespace())
        client._make_request = Mock()
        with self.assertRaisesRegex(WriteError, 'Unsupported component kind'):
            client.create_version('1', product='app', kind='unknown')
        client._make_request.assert_not_called()

    def test_cli_accepts_supported_kind_case_insensitively(self):
        args = create_parser().parse_args(['vers', 'create', '--prod', 'app', '--ver', '1', '--kind', 'LIBRARY'])
        self.assertEqual(args.kind, 'library')
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            create_parser().parse_args(['vers', 'create', '--prod', 'app', '--ver', '1', '--kind', 'unknown'])


class DuplicateVersionTests(unittest.TestCase):
    def setUp(self):
        self.client = LynkAPIClient(SimpleNamespace())
        self.client.write_versions = Mock(return_value=[{'id': 'existing', 'primaryComponent': {'version': '1'}}])
        self.client._write = Mock(side_effect=[{'id': 'new'}, {'id': 'primary'}])

    def test_duplicate_is_rejected_before_creation_even_with_env_id(self):
        with self.assertRaisesRegex(WriteError, '--replace'):
            self.client.create_version('1', environment_id='env', name='app')
        self.client._write.assert_not_called()

    def test_explicit_replace_is_sent_to_backend(self):
        self.client.create_version('1', environment_id='env', name='app', replace=True)
        self.assertTrue(self.client._write.call_args.args[-1]['replaceVersion'])

    def test_new_version_still_creates_without_replace(self):
        self.client.create_version('2', environment_id='env', name='app')
        self.assertNotIn('replaceVersion', self.client._write.call_args.args[-1])

    def test_race_rejection_preserves_recovery_id(self):
        self.client.write_versions.return_value = []
        self.client._write.side_effect = [{'id': 'new'}, WriteError('Version already exists')]
        with self.assertRaises(WriteError) as caught:
            self.client.create_version('1', environment_id='env', name='app')
        self.assertEqual(caught.exception.partial['versionId'], 'new')


class DuplicateComponentTests(unittest.TestCase):
    def setUp(self):
        self.client = LynkAPIClient(SimpleNamespace())
        self.client._read = Mock(return_value={'component': {'id': 'source', 'name': 'lib', 'version': '1', 'kind': 'library'}})
        self.client._connection = Mock(return_value=[{'id': 'existing', 'name': 'lib', 'version': '1'}])
        self.client._write = Mock(return_value={'id': 'copy'})

    def test_optional_check_rejects_name_version_collision(self):
        with self.assertRaisesRegex(WriteError, 'existing'):
            self.client.copy_component('target', component_id='source', check_duplicate=True)
        self.client._write.assert_not_called()

    def test_default_still_allows_independent_copies(self):
        self.client.copy_component('target', component_id='source')
        self.client._connection.assert_not_called()
        self.assertNotIn('preventDuplicate', self.client._write.call_args.args[-1])

    def test_check_is_sent_to_backend_for_race_protection(self):
        self.client._connection.return_value = [{'id': 'other', 'name': 'lib', 'version': '2'}]
        self.client.copy_component('target', component_id='source', check_duplicate=True)
        self.assertTrue(self.client._write.call_args.args[-1]['preventDuplicate'])

    def test_missing_and_empty_versions_match(self):
        self.client._read.return_value['component']['version'] = None
        self.client._connection.return_value[0]['version'] = ''
        with self.assertRaises(WriteError):
            self.client.copy_component('target', component_id='source', check_duplicate=True)
