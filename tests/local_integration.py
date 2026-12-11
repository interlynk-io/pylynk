"""Explicit local integration runner; never collected by unittest discovery."""
import argparse
import csv
import io
import json
from pathlib import Path
import sys
import subprocess
import shlex
import tempfile
import time
from uuid import uuid4

from local_creation_cases import Cases, MISSING, ROOT
from local_expanded import ExpandedCases


def require(condition, message):
    if not condition:
        raise AssertionError(message)


class IntegrationCases(ExpandedCases, Cases):
    def __init__(self, env_file, report_dir):
        super().__init__(env_file, report_dir)
        self.name += '-' + uuid4().hex[:8]

    def cli(self, name, args, expected='success', env=None, check=None, verify=None):
        if expected == 'observe':
            expected = 'success'
        codes = (0,) if expected == 'success' else (1, 2) if expected == 'failure' else (expected,)
        try:
            result = subprocess.run([sys.executable, str(ROOT / 'pylynk.py'), *args],
                                    cwd=self.directory, env=env or self.env,
                                    capture_output=True, text=True, timeout=45)
            stdout, stderr, code = self.redact(result.stdout), self.redact(result.stderr), result.returncode
        except subprocess.TimeoutExpired:
            stdout, stderr, code = '', 'Timed out after 45 seconds', 124
        try:
            data = json.loads(stdout)
        except ValueError:
            data = None
        row = dict(name=name, command=shlex.join(['pylynk', *args]), expected=expected,
                   exit=code, stdout=stdout, stderr=stderr, note='', status='PASS',
                   kind='injected' if name.lower().startswith('injected') else getattr(self, 'case_kind', 'live'))
        try:
            require(code in codes, f'Expected exit {codes}; got {code}')
            require('Traceback (most recent call last)' not in stdout + stderr, 'Uncaught exception')
            if check:
                check(data)
            if verify:
                verify(row)
        except Exception as exc:
            row['status'], row['note'] = 'FAIL', self.redact(str(exc)) or type(exc).__name__
        self.rows.append(row)
        self.save()
        print(f"{row['status']}: {name} (exit {code})", flush=True)
        return data

    def output_case(self, name, args, verify, expected='success', env=None):
        return self.cli(name, args, expected, env, verify=verify)

    def run_commands(self):
        prod = ['--prod', self.name]
        ready = self.cli('Create finalized read fixture', ['vers', 'create', *prod, '--ver', 'read-1', '--finalize', '--output', 'json'])
        require(ready and ready.get('versionId'), 'Read fixture creation failed')
        self.resources['read'] = ready
        target = [*prod, '--env', 'default', '--ver', 'read-1']
        identifier = ready['versionId']
        self.output_case('CLI version', ['version'], lambda r: require('version' in r['stdout'].lower(), 'Missing version'))
        for command in ('prods', 'vers', 'status', 'upload', 'download', 'gate', 'vulns', 'vex', 'report', 'parts', 'components'):
            self.output_case(command + ' help', [command, '--help'],
                             lambda r: require('usage:' in r['stdout'], 'Missing usage'))
        for command, selector, expected_id in [('prods', [], self.resources['product']['id']),
                                                ('vers', prod, identifier)]:
            self.cli(command + ' JSON', [command, *selector, '--output', 'json'],
                     check=lambda d, i=expected_id: require(isinstance(d, list) and any(r['ID'] == i for r in d), 'Created resource missing'))
            self.output_case(command + ' CSV', [command, *selector, '--output', 'csv'],
                             lambda r, i=expected_id: require(any(v.get('ID') == i for v in csv.DictReader(io.StringIO(r['stdout']))), 'Created resource absent from CSV'))
            self.output_case(command + ' table', [command, *selector, '--output', 'table'],
                             lambda r: require(bool(r['stdout'].strip()), 'Empty table'))
        empty = self.cli('Create empty product', ['prods', 'create', '--name', self.name + '-empty', '--output', 'json'])
        require(empty and empty.get('id'), 'Empty product creation failed')
        self.resources['emptyProduct'] = empty
        self.output_case('Empty environment', ['vers', '--prod', self.name + '-empty', '--output', 'json'],
                         lambda r: require('No versions found' in r['stdout'], 'Unexpected empty result'))
        self.cli('Processing status by name', ['status', *target, '--output', 'json'],
                 check=lambda d: require(isinstance(d, list) and bool(d), 'Missing processing stages'))
        self.output_case('Empty vulnerabilities', ['vulns', *target, '--output', 'json'],
                         lambda r: require('No vulnerabilities found' in r['stdout'], 'Expected vulnerability-free fixture'))
        self.output_case('Vulnerability columns', ['vulns', '--list-columns'],
                         lambda r: require('component_name' in r['stdout'], 'Missing columns'))
        # Gate state depends on the local organization's policies. Verify the exit
        # contract against the actual verdict, including fail-closed states.
        self.cli('Policy gate current verdict', ['gate', '--verId', identifier, '--no-wait', '--output', 'json'])
        row = self.rows[-1]
        try:
            verdict, _ = json.JSONDecoder().raw_decode(row['stdout'].lstrip())
            codes = {'PASS': 0, 'NO_POLICIES': 0, 'FAIL': 3, 'IN_PROGRESS': 4, 'ERROR': 4, 'NOT_EVALUATED': 4}
            require(row['exit'] == codes[verdict['status']], 'Gate exit does not match verdict')
            row['status'], row['note'] = 'PASS', 'Exit matches live verdict ' + verdict['status']
        except Exception as exc:
            row['status'], row['note'] = 'FAIL', str(exc)
        self.save()

        missing_file = str(self.directory / 'does-not-exist.json')
        negatives = [
            ('Unknown product listing', ['vers', '--prod', self.name + '-missing']),
            ('Unknown environment listing', ['vers', *prod, '--env', 'missing']),
            ('Missing upload file', ['upload', *prod, '--sbom', missing_file, '--retries', '0']),
            ('Unknown download ID', ['download', '--verId', MISSING]),
            ('Invalid download boolean', ['download', '--verId', identifier, '--vuln', 'maybe']),
            ('Invalid processing stage', ['download', '--verId', identifier, '--wait-for', 'unknown']),
            ('Gate requires explicit version', ['gate', *prod, '--no-wait']),
            ('Unknown gate ID', ['gate', '--verId', MISSING, '--no-wait']),
            ('Conflicting gate policy filters', ['gate', '--verId', identifier, '--policy-id', MISSING, '--policy-name', 'x']),
            ('Unknown report product', ['report', '--type', 'attribution', '--prod', self.name + '-missing']),
            ('Unsupported report', ['report', '--type', 'unknown', *prod]),
            ('Missing VEX action', ['vex']),
            ('Unknown VEX component vulnerability', ['vex', 'update', '--verId', identifier, '--component-vuln-id', MISSING, '--status', 'affected']),
            ('Missing bulk VEX file', ['vex', 'bulk-update', '--verId', identifier, '--file', missing_file]),
        ]
        for name, args in negatives:
            self.cli(name, args, 'failure')
        for filename, body in [('invalid.json', '{'), ('object.json', '{}')]:
            path = self.directory / filename
            path.write_text(body)
            self.cli('Bulk VEX rejects ' + filename, ['vex', 'bulk-update', '--verId', identifier, '--file', str(path)], 'failure')
        self.cli('Missing authentication', ['prods'], 'failure', env=dict(self.env, INTERLYNK_SECURITY_TOKEN=''))
        self.cli('Invalid authentication', ['prods'], 'failure', env=dict(self.env, INTERLYNK_SECURITY_TOKEN='invalid-integration-token'))

        # Upload a tiny deterministic SBOM instead of depending on sample inventory.
        fixture = {'bomFormat': 'CycloneDX', 'specVersion': '1.5', 'version': 1,
                   'serialNumber': 'urn:uuid:' + str(uuid4()),
                   'metadata': {'component': {'type': 'application', 'name': self.name, 'version': 'uploaded-1'}},
                   'components': [{'type': 'library', 'name': 'integration-library', 'version': '1.0',
                                   'licenses': [{'license': {'id': 'MIT'}}]}]}
        upload = self.directory / 'upload.json'
        upload.write_text(json.dumps(fixture))
        self.cli('Upload CycloneDX', ['upload', *prod, '--sbom', str(upload), '--retries', '0'])
        require(self.rows[-1]['status'] == 'PASS', 'Upload prerequisite failed')
        # Poll only for asynchronous ingestion; retain every attempt in the report.
        deadline = time.monotonic() + 120
        uploaded = None
        while time.monotonic() < deadline:
            versions = self.cli('Resolve uploaded version', ['vers', *prod, '--output', 'json'])
            uploaded = next((v for v in versions or [] if v.get('VERSION') == 'uploaded-1'), None)
            if uploaded:
                break
            time.sleep(2)
        require(uploaded, 'Uploaded version was not visible within 120 seconds')
        self.resources['uploaded'] = uploaded
        self.cli('Download by ID (documented contract)', ['download', '--verId', uploaded['ID'], '--out-file', str(self.directory / 'by-id.json')])
        for mode in ('converted', 'original'):
            path = self.directory / (mode + '.json')
            args = ['download', *prod, '--env', 'default', '--ver', 'uploaded-1', '--out-file', str(path)]
            args += ['--original'] if mode == 'original' else ['--spec', 'CycloneDX', '--spec-version', '1.5']
            def verify_download(_row):
                content = json.loads(path.read_text())
                require(content['bomFormat'] == 'CycloneDX', 'Wrong SBOM format')
                require(any(c['name'] == 'integration-library' for c in content['components']), 'Uploaded component missing')
            self.output_case('Download ' + mode, args, verify_download)
        path = self.directory / 'attribution.csv'
        self.output_case('Attribution report', ['report', '--type', 'attribution', *prod, '--ver', 'uploaded-1', '--output-file', str(path)],
                         lambda r: require(any(v['Component Name'] == 'integration-library' and 'MIT' in (v['Licenses'] + v['Declared Licenses'])
                                               for v in csv.DictReader(io.StringIO(path.read_text()))), 'Missing fixture license attribution'))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--run', action='store_true', help='Required: create retained resources on the local instance')
    parser.add_argument('--env-file', default='.env')
    parser.add_argument('--report-dir')
    args = parser.parse_args()
    if not args.run:
        parser.error('--run is required; local integration testing creates retained resources')
    suite = None
    try:
        suite = IntegrationCases(args.env_file, args.report_dir or tempfile.mkdtemp(prefix='pylynk-integration-'))
        suite.run()
        suite.run_commands()
        suite.run_expanded()
    except Exception as exc:
        message = suite.redact(str(exc)) if suite else 'Check the .env file, localhost API URL, and token'
        print('Integration setup or prerequisite failed: ' + message, file=sys.stderr)
        if suite:
            suite.rows.append(dict(name='Suite prerequisite', expected='success', exit=1, status='FAIL', stdout='', stderr=message))
        return 1
    finally:
        if suite:
            suite.save()
            print(f'Reports: {suite.directory}/results.md')
    failures = sum(r['status'] == 'FAIL' for r in suite.rows)
    print(f'{len(suite.rows)} cases; {failures} failed')
    return int(bool(failures))


if __name__ == '__main__':
    sys.exit(main())
