"""Opt-in live creation edge cases. Creates persistent test data on localhost only.

Run: .venv/bin/python tests/local_creation_cases.py --run --env-file .env
Reports and test resource IDs are written outside the repository by default.
"""
import argparse
from contextlib import contextmanager
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import shlex
import subprocess
import sys
import threading
from urllib.parse import urlparse

import requests

ROOT = Path(__file__).resolve().parents[1]
MISSING = '00000000-0000-0000-0000-000000000000'


class Cases:
    def __init__(self, env_file, report_dir):
        self.env = os.environ.copy()
        for line in Path(env_file).read_text().splitlines():
            line = line.strip()
            if not line or line.startswith('#'):
                continue
            if line.startswith('export '):
                line = line[7:]
            key, sep, value = line.partition('=')
            if sep and key.strip() in ('INTERLYNK_API_URL', 'INTERLYNK_SECURITY_TOKEN'):
                values = shlex.split(value, comments=True)
                self.env[key.strip()] = values[0] if values else ''
        self.url = self.env.get('INTERLYNK_API_URL', '')
        if urlparse(self.url).hostname not in ('localhost', '127.0.0.1', '::1'):
            raise ValueError('Only a localhost API is allowed')
        self.secret = self.env.get('INTERLYNK_SECURITY_TOKEN', '')
        if not self.secret:
            raise ValueError('INTERLYNK_SECURITY_TOKEN is required')
        self.directory = Path(report_dir)
        self.directory.mkdir(parents=True, exist_ok=True)
        self.name = 'pylynk-edge-' + datetime.now(timezone.utc).strftime('%Y%m%d-%H%M%S')
        self.rows = []
        self.resources = {}

    def redact(self, value):
        return value.replace(self.secret, '[REDACTED]')

    def save(self):
        (self.directory / 'results.json').write_text(json.dumps({
            'productName': self.name, 'resources': self.resources, 'cases': self.rows}, indent=2))
        lines = [f'# Local CLI cases: {self.name}', '',
                 'Test resources are retained for inspection. Fault-injection cases are simulated failures.', '',
                 '| Case | Kind | Expected | Result | Observed |', '|---|---|---|---|---|']
        for row in self.rows:
            observed = row.get('note') or row['stderr'] or row['stdout']
            observed = observed.replace('\n', ' ').replace('|', '\\|')[:450]
            lines.append(f"| {row['name']} | {row.get('kind', 'live')} | {row['expected']} | {row['status']} (exit {row['exit']}) | {observed} |")
        (self.directory / 'results.md').write_text('\n'.join(lines) + '\n')

    def cli(self, name, args, expected='success', env=None, check=None):
        command = [sys.executable, str(ROOT / 'pylynk.py'), *args]
        try:
            result = subprocess.run(command, cwd=ROOT, env=env or self.env,
                                    capture_output=True, text=True, timeout=45)
            stdout, stderr, code = self.redact(result.stdout), self.redact(result.stderr), result.returncode
        except subprocess.TimeoutExpired:
            stdout, stderr, code = '', 'Timed out after 45 seconds', 124
        try:
            data = json.loads(stdout)
        except ValueError:
            data = None
        passed = (code == 0 if expected == 'success' else code != 0)
        if expected == 'observe':
            passed = True
        note = ''
        if check:
            try:
                check(data)
            except Exception as exc:
                passed, note = False, str(exc) or type(exc).__name__
        self.rows.append({'name': name, 'command': shlex.join(['pylynk', *args]),
                          'expected': expected, 'exit': code, 'status': 'PASS' if passed else 'FAIL',
                          'stdout': stdout, 'stderr': stderr, 'note': note})
        self.save()
        print(f"{self.rows[-1]['status']}: {name} (exit {code})", flush=True)
        return data

    def api(self, query, variables):
        response = requests.post(self.url, headers={'Authorization': 'Bearer ' + self.secret},
                                 json={'query': query, 'variables': variables}, timeout=30)
        response.raise_for_status()
        data = response.json()
        if data.get('errors'):
            raise ValueError(self.redact(str(data['errors'])))
        return data['data']

    def component(self, sbom_id, **attributes):
        result = self.api('''mutation($input: ComponentCreateInput!) {
          componentCreate(input: $input) { component { id } errors }
        }''', {'input': dict(sbomId=sbom_id, kind='library', primary=False, **attributes)})['componentCreate']
        if result.get('errors'):
            raise ValueError(str(result['errors']))
        return result['component']['id']

    def sbom(self, identifier):
        return self.api('''query($id: Uuid!) { sbom(sbomId: $id) {
          id lifecycle primaryComponent { id version }
          sbomParts { id partId }
          components(sbomId: $id, first: 100, includeParts: false) {
            nodes { id name version primary kind licensesExp checksums { alg content } }
          }
        } }''', {'id': identifier})['sbom']

    @contextmanager
    def fail_operation(self, operation):
        """Forward real requests except one explicitly simulated GraphQL failure."""
        suite = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *_args):
                pass

            def do_POST(self):
                body = self.rfile.read(int(self.headers['Content-Length']))
                if json.loads(body).get('operationName') == operation:
                    payload = json.dumps({'errors': [{'message': 'Injected failure: ' + operation}]}).encode()
                    status = 200
                else:
                    upstream = requests.post(suite.url, data=body,
                                             headers={'Authorization': 'Bearer ' + suite.secret,
                                                      'Content-Type': 'application/json'}, timeout=30)
                    payload, status = upstream.content, upstream.status_code
                self.send_response(status)
                self.send_header('Content-Type', 'application/json')
                self.end_headers()
                self.wfile.write(payload)

        server = ThreadingHTTPServer(('127.0.0.1', 0), Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield dict(self.env, INTERLYNK_API_URL=f'http://127.0.0.1:{server.server_port}/graphql')
        finally:
            server.shutdown()
            server.server_close()
            thread.join()

    def run(self):
        def require(condition, message):
            if not condition:
                raise AssertionError(message)

        def partial_check(data):
            require(bool(data and data.get('partial', {}).get('versionId')), 'Missing recoverable version ID')
            saved = self.sbom(data['partial']['versionId'])
            require(saved['lifecycle'] == 'draft', 'Partial version must remain draft')

        def create(label, *extra, expected='success', check=None, env=None):
            return self.cli(label, ['vers', 'create', '--prod', self.name, *extra, '--output', 'json'],
                            expected, env, check)

        p = self.cli('Create product', ['prods', 'create', '--name', self.name, '--output', 'json'])
        if not p or not p.get('id'):
            raise RuntimeError('Cannot continue without a test product')
        self.resources['product'] = p
        envs = {e['name']: e['id'] for e in p['environments']['nodes']}
        self.cli('Duplicate product name', ['prods', 'create', '--name', self.name], 'failure')
        self.cli('Whitespace product name', ['prods', 'create', '--name', '   '], 'failure')
        target = create('Omitted env creates draft in default', '--ver', 'target-1',
                        check=lambda d: require(d['environmentId'] == envs['default'] and d['lifecycle'] == 'draft', 'Wrong default'))
        finalized = create('Case-insensitive production env and finalize', '--env', 'PrOdUcTiOn', '--ver', 'final-1', '--finalize',
                           check=lambda d: require(self.sbom(d['versionId'])['lifecycle'] == 'created', 'Not finalized'))
        source = self.cli('Create by environment ID', ['vers', 'create', '--envId', envs['development'], '--name', 'source',
                                                     '--ver', 'source-1', '--output', 'json'])
        self.resources.update(target=target, finalized=finalized, source=source)
        self.save()
        for label, args in [
            ('Missing version label', []), ('Blank version label', ['--ver', ' ']),
            ('Blank primary name', ['--ver', 'blank-name', '--name', ' ']),
            ('Unknown environment', ['--ver', 'missing-env', '--env', 'missing']),
            ('Environment whitespace is not trimmed', ['--ver', 'spaced-env', '--env', ' default ']),
        ]:
            create(label, *args, expected='failure')
        self.cli('Unknown product', ['vers', 'create', '--prod', self.name + '-absent', '--ver', '1'], 'failure')
        self.cli('ID creation requires primary name', ['vers', 'create', '--envId', envs['default'], '--ver', '1'], 'failure')
        self.cli('Conflicting environment selectors', ['vers', 'create', '--envId', envs['default'], '--env', 'default',
                                                       '--name', 'app', '--ver', '1'], 'failure')
        self.cli('Malformed environment ID', ['vers', 'create', '--envId', 'bad-id', '--name', 'app', '--ver', '1'], 'failure')
        self.cli('Nonexistent environment ID', ['vers', 'create', '--envId', MISSING, '--name', 'app', '--ver', '1'], 'failure')
        create('Unsupported component kind', '--ver', 'invalid-kind', '--kind', 'not-a-valid-kind', expected='failure')
        target_id, source_id = target['versionId'], source['versionId']
        part = ['parts', 'add', '--prod', self.name, '--ver', 'target-1', '--part-prod', self.name,
                '--part-env', 'development', '--part-ver', 'source-1']
        self.cli('Attach named cross-environment part', part + ['--output', 'json'])
        self.cli('Duplicate part attachment', part, 'failure')
        self.cli('Reject reverse edge cycle', ['parts', 'add', '--verId', source_id, '--partId', target_id], 'failure')
        self.cli('Self part link', ['parts', 'add', '--verId', target_id, '--partId', target_id], 'failure')
        self.cli('Nonexistent part ID', ['parts', 'add', '--verId', target_id, '--partId', MISSING], 'failure')
        self.cli('Missing explicit target version', ['parts', 'add', '--prod', self.name, '--partId', source_id], 'failure')
        self.cli('Conflicting target name and ID', ['parts', 'add', '--prod', self.name, '--verId', target_id,
                                                  '--partId', source_id], 'failure')
        self.cli('Names differing only by case do not match', ['parts', 'add', '--prod', self.name.upper(), '--ver', 'target-1',
                                                             '--partId', source_id], 'failure')
        a = self.component(source_id, name='edge-lib', version='1', licenses={'licensesExp': 'MIT'},
                           checksums=[{'alg': 'SHA_256', 'content': 'a' * 64}])
        self.component(source_id, name='edge-lib', version='2')
        copy = ['components', 'copy', '--verId', target_id, '--from-verId', source_id, '--component', 'edge-lib']
        self.cli('Ambiguous component name', copy, 'failure')
        one = self.cli('Disambiguate component by version', copy + ['--component-version', '1', '--output', 'json'])
        copied = next(c for c in self.sbom(target_id)['components']['nodes'] if c['id'] == one['componentId'])
        require(copied['licensesExp'] == 'MIT' and copied['checksums'][0]['alg'] == 'SHA-256', 'Copy lost metadata')
        self.rows[-1]['note'] = 'Copied selected version with MIT license and SHA-256 checksum; new component ID'
        self.cli('Optional copy guard rejects existing name/version',
                 copy + ['--component-version', '1', '--check-duplicate'], 'failure')
        self.cli('Optional copy guard allows a different version',
                 copy + ['--component-version', '2', '--check-duplicate', '--output', 'json'])

        self.cli('Copy source by ID', ['components', 'copy', '--verId', finalized['versionId'], '--componentId', a,
                                       '--output', 'json'], check=lambda d: require(
            self.sbom(finalized['versionId'])['lifecycle'] == 'edited', 'Expected finalized version to become edited'))
        self.rows[-1]['note'] = 'Copy into finalized version changes lifecycle from created to edited'
        twice = self.cli('Repeated component copy', copy + ['--component-version', '1', '--output', 'json'], 'observe')
        if twice:
            self.rows[-1]['note'] = 'Accepted repeated copy; returned another new component ID'
        self.cli('Copied duplicate components are ambiguous', ['components', 'copy', '--verId', source_id,
                 '--from-verId', target_id, '--component', 'edge-lib', '--component-version', '1'], 'failure')
        self.cli('Missing component ID', ['components', 'copy', '--verId', target_id, '--componentId', MISSING], 'failure')
        self.cli('Conflicting component selectors', ['components', 'copy', '--verId', target_id,
                 '--componentId', a, '--from-prod', self.name], 'failure')
        self.cli('Component only in attached part is excluded', ['components', 'copy', '--verId', source_id,
                 '--from-verId', target_id, '--component', 'source'], 'failure')
        self.cli('Missing source version for named component', ['components', 'copy', '--verId', target_id,
                 '--from-prod', self.name, '--component', 'edge-lib'], 'failure')
        self.cli('Default version listing contains drafts', ['vers', '--prod', self.name, '--output', 'json'],
                 check=lambda d: require(any(v['ID'] == target_id for v in d), 'Draft missing'))
        for operation, label in [('CreateComponent', 'Injected primary component failure'),
                                  ('FinalizeVersion', 'Injected finalization failure')]:
            with self.fail_operation(operation) as fault_env:
                data = create(label, '--ver', 'fault-' + operation.lower(), '--finalize',
                              expected='failure', check=partial_check, env=fault_env)
            partial = data['partial']
            stored = self.sbom(partial['versionId'])
            if operation == 'CreateComponent':
                require(stored['primaryComponent'] is None, 'Failed primary should not exist')
            else:
                require(stored['primaryComponent']['id'] == partial['primaryComponentId'],
                        'Finalization failure lost the primary component')
            self.resources[operation + 'Partial'] = data
            self.rows[-1]['note'] = 'Simulated error; actual draft persists and recovery ID returned'
        first = create('First duplicate version label', '--env', 'development', '--ver', 'duplicate-label')
        create('Repeat duplicate version label is rejected', '--env', 'development',
               '--ver', 'duplicate-label', expected='failure')
        second = create('Explicitly replace duplicate version label', '--env', 'development',
                        '--ver', 'duplicate-label', '--replace')
        self.resources['duplicateVersions'] = [first, second]
        if second:
            self.rows[-1]['note'] = 'Explicit replacement accepted; inspecting name resolution next'
        resolved = self.cli('Resolve duplicate version label', ['parts', 'add', '--prod', self.name, '--env', 'development',
                 '--ver', 'duplicate-label', '--partId', source_id, '--output', 'json'], 'observe')
        if resolved and second:
            versions = self.api('''query($id: Uuid!) { project(id: $id) {
              sbomVersions(first: 100) { nodes { id } }
              sbomAlternatives { id }
            } }''', {'id': source['environmentId']})['project']
            require(resolved['versionId'] == second['versionId'], 'Unexpected selected duplicate')
            require(first['versionId'] in [v['id'] for v in versions['sbomAlternatives']],
                    'Earlier duplicate was not moved to alternatives')
            require(first['versionId'] not in [v['id'] for v in versions['sbomVersions']['nodes']],
                    'Earlier duplicate still appears as a direct version')
            self.rows[-1]['note'] = 'New version replaces the earlier direct version; earlier ID remains accessible as an alternative'

        require(self.sbom(target_id)['primaryComponent']['id'] == target['primaryComponentId'], 'Copy replaced target primary')
        self.save()
        print(f'Reports: {self.directory}/results.md', flush=True)
        return sum(row['status'] == 'FAIL' for row in self.rows)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--run', action='store_true', help='Authorize creating retained local test data')
    parser.add_argument('--env-file', default='.env')
    parser.add_argument('--report-dir', default='/tmp/pylynk-edge-cases')
    args = parser.parse_args()
    if not args.run:
        parser.error('--run is required; this suite creates local test resources')
    suite = Cases(args.env_file, args.report_dir)
    try:
        return bool(suite.run())
    finally:
        suite.save()


if __name__ == '__main__':
    sys.exit(main())
