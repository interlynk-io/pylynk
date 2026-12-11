"""Single-instance live scenarios and explicitly labelled HTTP fault scenarios."""
import base64
import csv
import io
import json
import time
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from uuid import uuid4
from xml.sax.saxutils import escape

import requests

from local_creation_cases import MISSING, ROOT
from local_http import intercept


def require(value, message):
    if not value:
        raise AssertionError(message)


def json_output(row):
    # Gate polling emits progress before its JSON verdict; inspect the JSON object.
    text = row['stdout']
    start = text.find('{')
    return json.JSONDecoder().raw_decode(text[start:])[0]


class ExpandedCases:
    def assertion(self, name, action, kind='live'):
        row = dict(name=name, command='', expected='success', exit=0, stdout='',
                   stderr='', note='', status='PASS', kind=kind)
        try:
            action()
        except Exception as exc:
            row.update(status='FAIL', exit=1, note=self.redact(str(exc)))
        self.rows.append(row)
        self.save()
        print(f"{row['status']}: {name}", flush=True)
        return row['status'] == 'PASS'

    def mutation(self, field, input_type, attributes, selection):
        result = self.api(f'mutation($input:{input_type}!){{{field}(input:$input){{{selection} errors}}}}',
                          {'input': attributes})[field]
        require(not result.get('errors'), str(result.get('errors')))
        return result

    def findings(self, sid):
        return self.api('''query($id:Uuid!){sbom(sbomId:$id){vulns(sbomId:$id,first:100){nodes{
          id vuln{vulnId sev} component{name version} vexStatus{id name}
          vexJustification{id name} cdxResponse{id name} detail note impact actionStmt fixedIn
        }}}}''', {'id': sid})['sbom']['vulns']['nodes']

    def wait_until(self, description, read, predicate, timeout=90):
        deadline = time.monotonic() + timeout
        next_update = time.monotonic() + 20
        while True:
            value = read()
            if predicate(value):
                return value
            require(time.monotonic() < deadline, description + ' timed out')
            if time.monotonic() >= next_update:
                print('Waiting: ' + description, flush=True)
                next_update += 20
            time.sleep(1)

    def upload_fixture(self, label, filename, content):
        path = self.directory / filename
        path.write_text(content)
        self.cli('Upload ' + label, ['upload', '--prod', self.name, '--env', 'default',
                                   '--sbom', str(path), '--retries', '0'])
        require(self.rows[-1]['status'] == 'PASS', 'Upload prerequisite failed: ' + label)
        # Query the backend directly while polling, keeping case counts stable.
        env_id = self.resources['read']['environmentId']
        versions = self.wait_until('ingest ' + label,
            lambda: self.api('query($id:Uuid!){project(id:$id){sbomVersions(first:100){nodes{id primaryComponent{version}}}}}',
                             {'id': env_id})['project']['sbomVersions']['nodes'],
            lambda vs: any((v.get('primaryComponent') or {}).get('version') == label for v in vs))
        sid = next(v['id'] for v in versions if (v.get('primaryComponent') or {}).get('version') == label)
        self.resources[label] = sid
        self.save()
        return sid

    def download_case(self, name, sid, flags, verify):
        path = self.directory / (name.lower().replace(' ', '-') + '.out')
        self.output_case(name, ['download', '--verId', sid, '--out-file', str(path), *flags],
                         lambda row: verify(path.read_text()))

    def run_formats(self):
        name = 'library, "quoted" Ω'
        notice = 'Copyright 2026 Example, Inc.\nSecond "line"'
        fixture = {'bomFormat': 'CycloneDX', 'specVersion': '1.5', 'version': 1,
                   'serialNumber': 'urn:uuid:' + str(uuid4()),
                   'metadata': {'component': {'type': 'application', 'name': self.name, 'version': 'rich-json'}},
                   'components': [{'type': 'library', 'bom-ref': 'rich-lib', 'name': name, 'version': '1.0',
                                   'copyright': notice, 'description': 'Fixture metadata',
                                   'licenses': [{'expression': 'MIT OR Apache-2.0'}]}]}
        sid = self.upload_fixture('rich-json', 'rich.json', json.dumps(fixture))
        self.resources['richComponentName'] = name
        self.resources['richVersion'] = sid
        def cdx(text, version=None):
            d = json.loads(text)
            require(d['bomFormat'] == 'CycloneDX', 'Wrong format')
            require(any(c['name'] == name for c in d['components']), 'Missing named component')
            if version:
                require(d['specVersion'] == version, 'Requested specification version was ignored')
        for ver in ('1.4', '1.5', '1.6'):
            self.download_case('CycloneDX ' + ver, sid, ['--spec', 'CycloneDX', '--spec-version', ver],
                               lambda text, ver=ver: cdx(text, ver))
        self.download_case('SPDX conversion', sid, ['--spec', 'SPDX', '--spec-version', '2.3'],
                           lambda text: require(json.loads(text)['spdxVersion'] in ('SPDX-2.3', '2.3'), 'Wrong SPDX version'))
        self.download_case('Original exact JSON', sid, ['--original'],
                           lambda text: require(json.loads(text) == fixture, 'Original upload changed'))
        for flag in ('--lite', '--dont-package-sbom', '--include-support-status', '--exclude-parts'):
            self.download_case('Download ' + flag[2:], sid, [flag], cdx)
        self.download_case('Empty support status CSV', sid, ['--support-level-only'],
                           lambda text: require('Component Name' in csv.DictReader(io.StringIO(text)).fieldnames,
                                                'Missing support CSV headers'))
        component_id = next(c['id'] for c in self.sbom(sid)['components']['nodes'] if c['name'] == name)
        support = self.mutation('componentSupportLevelCreate', 'ComponentSupportLevelCreateInput',
            {'componentId': component_id, 'level': 'actively_maintained', 'notes': 'Fixture, "reviewed"'},
            'componentSupportLevel{id}')
        self.resources['supportLevel'] = support['componentSupportLevel']
        self.download_case('Support status CSV readback', sid, ['--support-level-only'],
            lambda text: require(any(r['Component Name'] == name and r['Impact Level'] == 'actively_maintained'
                                     and r['Notes'] == 'Fixture, "reviewed"'
                                     for r in csv.DictReader(io.StringIO(text))), 'Missing support fixture values'))
        self.cli('Reject unsupported specification', ['download', '--verId', sid, '--spec', 'unknown'], expected=2)
        for flag in ('--include-license-text', None):
            path = self.directory / ('attribution-text.csv' if flag else 'attribution-rich.csv')
            def verify_report(row):
                rows = list(csv.DictReader(io.StringIO(path.read_text())))
                comp = next(v for v in rows if v['Component Name'] == name)
                require('MIT' in comp['Licenses'] + comp['Declared Licenses'], 'Missing MIT')
                require('Apache-2.0' in comp['Licenses'] + comp['Declared Licenses'], 'Missing Apache')
                require(comp['Copyright'] == notice.replace('\n', ' '), 'CSV quoting/newline round trip failed')
                if flag:
                    require(bool(comp['License Texts']), 'Missing license text')
            self.output_case('Attribution rich ' + str(flag), ['report', '--type', 'attribution', '--prod', self.name,
                '--env', 'default', '--ver', 'rich-json', '--output-file', str(path), *([flag] if flag else [])], verify_report)
        self.output_case('Empty attribution', ['report', '--type', 'attribution', '--prod', self.name,
                         '--env', 'default', '--ver', 'read-1'],
                         lambda r: require(all(not row['Licenses'] and not row['Declared Licenses'] for row in csv.DictReader(io.StringIO(r['stdout']))), 'Unexpected licenses'))
        xml = f'''<?xml version="1.0" encoding="UTF-8"?>
<bom xmlns="http://cyclonedx.org/schema/bom/1.5" serialNumber="urn:uuid:{uuid4()}" version="1">
<metadata><component type="application"><name>{escape(self.name)}</name><version>cdx-xml</version></component></metadata>
<components><component type="library"><name>xml-library</name><version>1.0</version><licenses><license><id>MIT</id></license></licenses></component></components></bom>'''
        xml_id = self.upload_fixture('cdx-xml', 'upload.xml', xml)
        self.download_case('Original XML', xml_id, ['--original'],
                           lambda text: require(text == xml, 'Original XML changed'))
        self.download_case('XML to JSON', xml_id, ['--spec', 'CycloneDX'],
                           lambda text: require(any(c['name'] == 'xml-library' for c in json.loads(text)['components']), 'XML component missing'))
        for fmt in ('json', 'spdx'):
            label = 'spdx-' + fmt
            namespace = 'https://example.invalid/' + str(uuid4())
            if fmt == 'json':
                body = json.dumps({'spdxVersion': 'SPDX-2.3', 'dataLicense': 'CC0-1.0', 'SPDXID': 'SPDXRef-DOCUMENT',
                    'name': self.name, 'documentNamespace': namespace,
                    'creationInfo': {'creators': ['Tool: pylynk-integration'], 'created': '2026-01-01T00:00:00Z'},
                    'packages': [{'SPDXID': 'SPDXRef-app', 'name': self.name, 'versionInfo': label,
                                  'downloadLocation': 'NOASSERTION', 'filesAnalyzed': False, 'licenseConcluded': 'MIT'}],
                    'relationships': [{'spdxElementId': 'SPDXRef-DOCUMENT', 'relationshipType': 'DESCRIBES',
                                       'relatedSpdxElement': 'SPDXRef-app'}]})
            else:
                body = f'''SPDXVersion: SPDX-2.3
DataLicense: CC0-1.0
SPDXID: SPDXRef-DOCUMENT
DocumentName: {self.name}
DocumentNamespace: {namespace}
Creator: Tool: pylynk-integration
Created: 2026-01-01T00:00:00Z
PackageName: {self.name}
SPDXID: SPDXRef-app
PackageVersion: {label}
PackageDownloadLocation: NOASSERTION
FilesAnalyzed: false
PackageLicenseConcluded: MIT
Relationship: SPDXRef-DOCUMENT DESCRIBES SPDXRef-app
'''
            if fmt == 'spdx':
                path = self.directory / 'upload.spdx'; path.write_text(body)
                self.output_case('Reject unsupported SPDX tag-value upload', ['upload', '--prod', self.name, '--sbom', str(path), '--retries', '0'],
                    lambda r: require('Invalid file type' in r['stdout'], 'Unexpected rejection'), expected=1)
                continue
            spdx_id = self.upload_fixture(label, 'upload.' + fmt, body)
            self.download_case('Round trip ' + label, spdx_id, ['--spec', 'CycloneDX'],
                lambda text, label=label: require(json.loads(text)['metadata']['component']['version'] == label, 'SPDX version missing'))

    def run_vex(self):
        sid = self.resources['richVersion']
        c1 = self.component(sid, name='vex-library', version='1')
        c2 = self.component(sid, name='vex-library', version='2')
        vuln_name = 'PYLYNK-' + uuid4().hex
        custom = self.mutation('customVulnCreate', 'CustomVulnCreateInput', {
            'vulnIdentifier': vuln_name, 'sev': 'high', 'cvssScore': 7.5,
            'desc': 'Deterministic local integration vulnerability',
            'customVulnSbomsAttributes': [{'sbomId': sid, 'componentId': c} for c in (c1, c2)]}, 'customVuln{id}')
        self.resources['customVulnerability'] = custom['customVuln']
        self.mutation('sbomVulnScan', 'SbomVulnScanInput', {'sbomId': sid}, 'sbom{id}')
        nodes = self.wait_until('custom vulnerability scan', lambda: self.findings(sid), lambda n: len(n) == 2)
        ids = [n['id'] for n in sorted(nodes, key=lambda n: n['component']['version'])]
        self.resources['findings'] = ids
        self.save()
        target = ['--prod', self.name, '--env', 'default', '--ver', 'rich-json']
        columns = ['--columns', 'id,component_name,component_version,severity,status']
        for fmt in ('json', 'csv', 'table'):
            def check(row):
                if fmt == 'table':
                    require(vuln_name in row['stdout'] and 'vex-library' in row['stdout'], 'Missing vulnerability')
                    return
                rows = json.loads(row['stdout']) if fmt == 'json' else list(csv.DictReader(io.StringIO(row['stdout'])))
                require(len(rows) == 2, 'Wrong vulnerability row count')
                require({r['COMPONENT VERSION'] for r in rows} == {'1', '2'}, 'Missing component versions')
                require(all(r['SEVERITY'].lower() == 'high' for r in rows), 'Wrong severity')
            self.output_case('Populated vulnerabilities ' + fmt, ['vulns', *target, *columns, '--output', fmt], check)
        self.cli('Vulnerabilities default environment JSON', ['vulns', '--prod', self.name, '--ver', 'rich-json', '--output', 'json'],
                 check=lambda d: require(isinstance(d, list) and len(d) == 2, 'Default environment output is not JSON'))
        self.cli('Vulnerability detail columns', ['vulns', *target, '--vuln-details', '--vex-details', '--timestamp-details', '--output', 'json'],
                 check=lambda d: require(len(d) == 2 and all(k in d[0] for k in ('CVSS', 'DETAILS', 'PUBLISHED')), 'Missing detail columns'))
        def persisted(status, detail=None, selected=None):
            rows = self.findings(sid)
            rows = [r for r in rows if not selected or r['id'] in selected]
            require(rows and all(r['vexStatus']['name'].lower().replace(' ', '_') == status for r in rows), 'VEX status did not persist')
            if detail is not None:
                require(all(r['detail'] == detail for r in rows), 'VEX detail did not persist')
        self.cli('VEX rejects ambiguous component', ['vex', 'update', *target, '--vuln', vuln_name,
                 '--component', 'vex-library', '--status', 'affected'], expected=1)
        self.output_case('VEX update by name', ['vex', 'update', *target, '--vuln', vuln_name,
            '--component', 'vex-library', '--component-version', '1', '--status', 'Affected', '--detail', 'single detail', '--output', 'json'],
            lambda r: persisted('affected', 'single detail', [ids[0]]))
        self.output_case('VEX update by ID', ['vex', 'update', '--verId', sid, '--component-vuln-id', ids[1],
            '--status', 'in-triage', '--detail', 'ID detail', '--no-propagate'],
            lambda r: persisted('in_triage', 'ID detail', [ids[1]]))
        self.output_case('VEX repeated IDs bulk', ['vex', 'bulk-update', '--verId', sid,
            '--component-vuln-id', ids[0], '--component-vuln-id', ids[1], '--status', 'affected', '--detail', 'bulk detail', '--output', 'json'],
            lambda r: persisted('affected', 'bulk detail'))
        for ext in ('json', 'csv'):
            path = self.directory / ('vex-success.' + ext)
            rows = [{'component_vuln_id': identifier, 'status': 'in_triage', 'detail': f'row {i}, "quoted" Ω\nnext'} for i, identifier in enumerate(ids)]
            if ext == 'json':
                path.write_text(json.dumps(rows))
            else:
                with path.open('w', newline='') as file:
                    writer = csv.DictWriter(file, fieldnames=list(rows[0])); writer.writeheader(); writer.writerows(rows)
            def check_rows(_row):
                stored = {v['id']: v for v in self.findings(sid)}
                for row in rows:
                    require(stored[row['component_vuln_id']]['detail'] == row['detail'], 'Grouped updates lost distinct details')
            self.output_case('VEX bulk ' + ext + ' readback', ['vex', 'bulk-update', '--verId', sid, '--file', str(path)], check_rows)
        path = self.directory / 'vex-names.json'
        path.write_text(json.dumps([{'vuln': vuln_name, 'component': 'vex-library', 'component_version': str(i),
                                    'status': 'affected', 'detail': 'names'} for i in (1, 2)]))
        self.output_case('VEX bulk name resolution', ['vex', 'bulk-update', *target, '--file', str(path)],
                         lambda r: persisted('affected', 'names'))
        before = self.findings(sid)
        path.write_text(json.dumps([{'vuln': vuln_name, 'component': 'vex-library', 'component_version': '1', 'status': 'in_triage'},
                                   {'vuln': 'PYLYNK-MISSING', 'status': 'affected'}]))
        self.output_case('VEX mixed rows validate before write', ['vex', 'bulk-update', *target, '--file', str(path)],
                         lambda r: require(self.findings(sid) == before, 'Validation failure changed VEX'), expected=1)
        for label, body in [('empty', []), ('null-row', [None]), ('string-row', ['bad']), ('missing-status', [{'component_vuln_id': ids[0]}])]:
            path = self.directory / ('vex-' + label + '.json'); path.write_text(json.dumps(body))
            self.cli('VEX rejects ' + label, ['vex', 'bulk-update', '--verId', sid, '--file', str(path)], expected=1)
        self.cli('VEX rejects unknown status', ['vex', 'update', '--verId', sid, '--component-vuln-id', ids[0], '--status', 'unknown-status'], expected=1)
        statuses = self.api('query { vexStatuses { id name } }', {})['vexStatuses']
        fixed = next(v['id'] for v in statuses if v['name'] == 'Fixed')
        self.output_case('VEX fixed by status ID', ['vex', 'update', '--verId', sid, '--component-vuln-id', ids[0],
            '--status-id', fixed, '--note', 'fixed note'],
            lambda r: require(next(v for v in self.findings(sid) if v['id'] == ids[0])['note'] == 'fixed note', 'Note not persisted'))
        self.output_case('VEX not affected justification', ['vex', 'update', '--verId', sid, '--component-vuln-id', ids[0],
            '--status', 'Not Affected', '--justification', 'Code not reachable', '--impact', 'No reachable path'],
            lambda r: require(any(v['id'] == ids[0] and v['vexStatus']['name'] == 'Not Affected' and
                                  v['vexJustification']['name'] == 'Code not reachable' and v['impact'] == 'No reachable path'
                                  for v in self.findings(sid)), 'Justification/impact not persisted'))
        self.output_case('VEX affected remediation', ['vex', 'update', '--verId', sid, '--component-vuln-id', ids[0],
            '--status', 'affected', '--response', 'Update', '--action', 'Upgrade library', '--fixed-in', '3.0'],
            lambda r: require(any(v['id'] == ids[0] and v['cdxResponse']['name'] == 'Update' and
                                  v['actionStmt'] == 'Upgrade library' and v['fixedIn'] == '3.0'
                                  for v in self.findings(sid)), 'Remediation fields not persisted'))
        for flag in ('true', 'false', 'yes', 'no', '1', '0'):
            self.download_case('Vulnerability export ' + flag, sid, ['--vuln', flag],
                lambda text, flag=flag: require(bool(json.loads(text).get('vulnerabilities')) == (flag in ('true', 'yes', '1')), 'Vulnerability inclusion mismatch'))
        self.run_vulnerability_pagination(sid, target)

    def run_vulnerability_pagination(self, sid, target):
        # Force a small page size through the local proxy; all data remains real.
        def small_page(request, index):
            if request.get('operationName') != 'GetVulnProductDetails':
                return None
            request['variables']['first'] = 1
            result = requests.post(self.url, json=request, headers={'Authorization': 'Bearer ' + self.secret}, timeout=30)
            return result.status_code, result.json()
        with intercept(self, small_page) as (env, calls):
            self.output_case('Live vulnerability cursor pagination', ['vulns', *target, '--output', 'json'],
                lambda r: require(len(json.loads(r['stdout'])) == 2 and
                    any(c.get('variables', {}).get('after') for c in calls if c.get('operationName') == 'GetVulnProductDetails'), 'Second page not consumed'), env=env)

    def run_policies(self):
        sid = self.resources['richVersion']; env_id = self.resources['read']['environmentId']
        policies = []
        for label, result_type, component_name in [('pass', 'FAIL', 'absent-component'), ('fail', 'FAIL', 'vex-library'), ('warn', 'WARN', 'vex-library')]:
            policy_name = self.name + '-' + label
            policy = self.mutation('policyCreate', 'PolicyCreateInput', {'name': policy_name, 'operator': 'ALL',
                'resultType': result_type, 'isEnabled': True, 'notificationEnabled': False, 'createTicket': False,
                'policyInclusionsAttributes': [{'projectId': env_id}],
                'policyRulesAttributes': [{'subject': 'COMPONENT_NAME', 'operator': 'IS', 'value': component_name}]}, 'policy{id}')['policy']
            policies.append(policy['id']); self.resources['policies'] = policies; self.save()
            self.mutation('sbomPolicyScan', 'SbomPolicyScanInput', {'sbomId': sid, 'policyId': policy['id']}, '')
            gate_query = 'query($id:Uuid!,$p:Uuid!){sbomPolicyGate(sbomId:$id,policyId:$p){status counts{total}}}'
            self.wait_until('policy scan ' + label,
                lambda: self.api(gate_query, {'id': sid, 'p': policy['id']})['sbomPolicyGate'],
                lambda g: g and g['status'] in ('PASS', 'FAIL') and g['counts']['total'] == 1)
            for selector in (['--policy-id', policy['id']], ['--policy-name', policy_name]):
                self.output_case('Live gate ' + label + ' ' + selector[0], ['gate', '--verId', sid, *selector, '--timeout', '20', '--poll-interval', '1', '--output', 'json'],
                    lambda r, label=label: require(json_output(r)['status'] == ('FAIL' if label == 'fail' else 'PASS'), 'Wrong live verdict'),
                    expected=3 if label == 'fail' else 0)
            if label == 'warn':
                self.output_case('Live gate warn threshold', ['gate', '--verId', sid, '--policy-id', policy['id'], '--fail-on', 'warn', '--timeout', '20', '--poll-interval', '1', '--output', 'json'],
                    lambda r: require(json_output(r)['status'] == 'FAIL', 'Warning did not block'), expected=3)

    def run_faults(self):
        sid = self.resources['read']['versionId']
        # These are protocol tests, not claims of backend policy evaluation coverage.
        for state, code in [('PASS', 0), ('NO_POLICIES', 0), ('FAIL', 3), ('IN_PROGRESS', 4), ('ERROR', 4), ('NOT_EVALUATED', 4), ('UNEXPECTED', 4)]:
            with intercept(self, lambda req, n, state=state: (200, {'data': {'sbomPolicyGate': {'status': state, 'counts': {}, 'violatingPolicies': []}}})) as (env, calls):
                self.output_case('Injected gate ' + state, ['gate', '--verId', sid, '--no-wait', '--output', 'json'],
                    lambda r, state=state: require(json_output(r)['status'] == state and len(calls) == 1, 'Unexpected polling or verdict'), expected=code, env=env)
        for final in ('PASS', 'ERROR'):
            def transition(req, n):
                state = 'IN_PROGRESS' if n == 1 else final
                return 200, {'data': {'sbomPolicyGate': {'status': state, 'counts': {}, 'violatingPolicies': []}}}
            with intercept(self, transition) as (env, calls):
                self.output_case('Injected gate wait ' + final, ['gate', '--verId', sid, '--timeout', '2', '--poll-interval', '1', '--output', 'json'],
                    lambda r, final=final: require(len(calls) >= 2 and json_output(r)['status'] == final, 'Polling contract failed'),
                    expected=0 if final == 'PASS' else 4, env=env)
        encoded = base64.b64encode(b'{"bomFormat":"CycloneDX","components":[]}').decode()
        for ready in (True, False):
            def download(req, n):
                done = ready and n > 1
                return 200, {'data': {'sbom': {'download': {'ready': done, 'content': encoded if done else None,
                    'contentType': 'application/json', 'filename': 'wait.json', 'processingStatus': {'automation': 'IN_PROGRESS'}}}}}
            with intercept(self, download) as (env, calls):
                path = self.directory / ('wait-' + str(ready) + '.json')
                def check(r):
                    require(len(calls) >= (2 if ready else 1), 'No poll')
                    require(all(c['variables']['requireCompleted'] == ['AUTOMATION', 'VULN_SCAN'] for c in calls), 'Stage mapping wrong')
                    require(path.exists() == ready, 'Unexpected file on timeout or missing completed file')
                self.output_case('Injected download wait ' + str(ready), ['download', '--verId', sid,
                    '--wait-for', 'automation,vuln-scan', '--poll-interval', '1', '--poll-timeout', '2', '--out-file', str(path)],
                    check, expected=0 if ready else 1, env=env)
        upload_path = self.directory / 'rich.json'
        for status, repeats, expected_calls in [(500, 1, 2), (429, 1, 2), (401, 1, 1), (403, 1, 1), (400, 1, 1), (503, 5, 2)]:
            def upload(req, n):
                return (status, {'errors': [{'message': 'Injected HTTP failure'}]}) if n <= repeats else (200, {'data': {'sbomUpload': {'errors': []}}})
            with intercept(self, upload) as (env, calls):
                self.output_case('Injected upload HTTP ' + str(status), ['upload', '--prod', self.name,
                    '--sbom', str(upload_path), '--retries', '1'],
                    lambda r, count=expected_calls: require(len(calls) == count, 'Wrong retry count'),
                    expected=0 if repeats == 1 and status in (500, 429) else 1, env=env)
        for label, payload in [('GraphQL errors', {'errors': [{'message': 'Denied'}]}), ('null data', {'data': None}),
                               ('missing payload', {'data': {}}), ('invalid JSON', 'not JSON')]:
            with intercept(self, lambda req, n, p=payload: (200, p)) as (env, calls):
                self.cli('Injected upload ' + label, ['upload', '--prod', self.name, '--sbom', str(upload_path), '--retries', '0'], expected=1, env=env)
        target = ['--prod', self.name, '--env', 'default', '--ver', 'rich-json']
        for command, operation, extra in [('vulns', 'GetVulnProductDetails', []), ('report', 'GetAttributionsData', ['--type', 'attribution'])]:
            with intercept(self, lambda req, n, op=operation: (200, {'errors': [{'message': 'Injected read failure'}]}) if req.get('operationName') == op else None) as (env, calls):
                self.cli('Injected ' + command + ' read failure', [command, *target, *extra], expected=1, env=env)

        custom = self.directory / 'custom-fields.json'
        custom.write_text(json.dumps([{'componentVulnCustomFieldDefinitionId': MISSING, 'value': 'reviewed'}]))
        def vex_payload(req, n):
            variables = req.get('variables', {})
            require(variables.get('propagateVex') is True, 'Propagation flag not sent')
            require(variables.get('componentVulnCustomFieldAttributes') == json.loads(custom.read_text()), 'Custom fields not sent')
            return 200, {'data': {'componentVexUpdate': {'componentVuln': {'id': MISSING}, 'errors': []}}}
        with intercept(self, vex_payload) as (env, calls):
            self.cli('Injected VEX custom fields and propagation payload', ['vex', 'update', '--verId', sid,
                '--component-vuln-id', MISSING, '--status-id', MISSING, '--propagate', '--custom-fields-file', str(custom)], env=env)
        for body in ('{', '{}'):
            custom.write_text(body)
            self.cli('VEX rejects custom fields ' + body, ['vex', 'update', '--verId', sid,
                '--component-vuln-id', MISSING, '--status-id', MISSING, '--custom-fields-file', str(custom)], expected=1)
        # A failed second page must not turn a partial vulnerability list into success.
        page_calls = []
        def failed_page(req, n):
            if req.get('operationName') != 'GetVulnProductDetails':
                return None
            page_calls.append(req)
            if len(page_calls) == 1:
                return 200, {'data': {'sbom': {'vulns': {'nodes': [{'id': MISSING}], 'totalCount': 2,
                    'pageInfo': {'hasNextPage': True, 'endCursor': 'next-page'}}}}}
            return 200, {'errors': [{'message': 'Injected second-page failure'}]}
        with intercept(self, failed_page) as (env, calls):
            self.output_case('Injected vulnerability second-page failure', ['vulns', *target, '--output', 'json'],
                lambda r: require(len(page_calls) == 2 and page_calls[1]['variables']['after'] == 'next-page', 'Missing second page'), expected=1, env=env)

    def run_status(self):
        sid = self.resources['read']['versionId']
        # A newer version exists, so the explicit ID must never resolve to latest.
        self.cli('Status explicit ID', ['status', '--prod', self.name, '--verId', sid, '--output', 'json'],
                 check=lambda d: require(isinstance(d, list) and len(d) == 5, 'Invalid status output'))
        self.cli('Status default environment JSON', ['status', '--prod', self.name, '--ver', 'read-1', '--output', 'json'],
                 check=lambda d: require(isinstance(d, list) and len(d) == 5, 'Default environment output is not JSON'))
        self.cli('Status unknown ID', ['status', '--prod', self.name, '--verId', MISSING], expected=1)
        for state in ('NOT_STARTED', 'IN_PROGRESS', 'FINISHED', 'ERROR'):
            def status(req, n):
                return 200, {'data': {'sbom': {'id': sid, 'vulnRunStatus': state, 'project': {'id': 'fixture-env'}}}}
            with intercept(self, status) as (env, calls):
                def check_status(row):
                    values = {v['ACTION KEY']: v['STATUS'] for v in json.loads(row['stdout'])}
                    wanted = 'COMPLETED' if state in ('FINISHED', 'IN_PROGRESS') else 'NOT_STARTED' if state == 'NOT_STARTED' else 'UNKNOWN'
                    require(len(values) == 5, 'Missing processing stages')
                    require(values['vulnScanStatus'] == ('IN_PROGRESS' if state == 'IN_PROGRESS' else wanted), 'Wrong scan status')
                    require(all(v == wanted for k, v in values.items() if k != 'vulnScanStatus'), 'Wrong derived stages')
                    require(all(c.get('variables', {}).get('sbomId') == sid for c in calls), 'Explicit ID was not honored')
                self.output_case('Injected status ' + state, ['status', '--prod', self.name, '--verId', sid, '--output', 'json'], check_status, env=env)

    def run_validation(self):
        sid = self.resources['read']['versionId']
        for command, flag, value in [('upload', '--retries', '-1'), ('download', '--poll-interval', '0'),
                                     ('download', '--poll-timeout', '-1'), ('gate', '--poll-interval', '-1'),
                                     ('gate', '--timeout', '-1')]:
            args = ['--prod', self.name, '--sbom', str(self.directory / 'rich.json')] if command == 'upload' else ['--verId', sid]
            self.cli('Reject ' + command + ' ' + flag + ' ' + value, [command, *args, flag, value], expected=2)
        for path, body in [('empty.json', ''), ('malformed.json', '{'), ('not-sbom.json', '{}')]:
            file = self.directory / path; file.write_text(body)
            self.cli('Reject upload ' + path, ['upload', '--prod', self.name, '--sbom', str(file), '--retries', '0'], expected=1)
        self.cli('Download unwritable output', ['download', '--verId', self.resources['richVersion'],
                 '--out-file', str(self.directory)], expected=1)
        self.cli('Report unwritable output', ['report', '--type', 'attribution', '--prod', self.name,
                 '--env', 'default', '--ver', 'rich-json', '--output-file', str(self.directory)], expected=1)
        self.cli('Vulnerabilities explicit ID', ['vulns', '--verId', self.resources['richVersion'], '--output', 'json'],
                 check=lambda d: require(isinstance(d, list) and len(d) == 2, 'ID selection lost findings'))
        self.output_case('Report explicit ID', ['report', '--type', 'attribution', '--prod', self.name,
                 '--verId', self.resources['richVersion']],
                 lambda r: require(self.resources['richComponentName'] in {v['Component Name'] for v in csv.DictReader(io.StringIO(r['stdout']))}, 'ID selected wrong version'))

    def run_concurrency(self):
        target = self.cli('Create concurrent target', ['vers', 'create', '--prod', self.name,
            '--ver', 'concurrent-target', '--output', 'json'])
        source = self.cli('Create concurrent source', ['vers', 'create', '--prod', self.name,
            '--ver', 'concurrent-source', '--output', 'json'])
        require(target and source, 'Concurrent fixtures missing')
        target_id, source_id = target['versionId'], source['versionId']
        self.resources['concurrentTarget'], self.resources['concurrentSource'] = target, source
        cid = self.component(source_id, name='concurrent-lib', version='1')
        def race(args):
            def invoke(_):
                return subprocess.run([sys.executable, str(ROOT / 'pylynk.py'), *args],
                    env=self.env, cwd=self.directory, capture_output=True, text=True, timeout=45)
            with ThreadPoolExecutor(max_workers=2) as pool:
                results = list(pool.map(invoke, range(2)))
            require(sorted(r.returncode for r in results) == [0, 1],
                    'Expected one accepted write and one duplicate rejection: ' + str([r.returncode for r in results]))
            require(all('Traceback' not in r.stderr for r in results), 'Concurrent write crashed')
        def parts():
            race(['parts', 'add', '--verId', target_id, '--partId', source_id])
            require(len(self.sbom(target_id)['sbomParts']) == 1, 'Duplicate part persisted')
        def components():
            race(['components', 'copy', '--verId', target_id, '--componentId', cid, '--check-duplicate'])
            require(sum(c['name'] == 'concurrent-lib' for c in self.sbom(target_id)['components']['nodes']) == 1,
                    'Duplicate guarded copy persisted')
        self.assertion('Concurrent duplicate part writes', parts)
        self.assertion('Concurrent guarded component copies', components)

    def run_listing_pagination(self):
        expected_ids = {self.resources['read']['versionId'], self.resources['target']['versionId']}
        def tiny_pages(req, n):
            if req.get('operationName') not in ('WriteVersions', 'CopyComponents', 'GetAttributionsData'):
                return None
            # Query constants use literal page sizes in the creation client.
            req['query'] = req['query'].replace('first: 100', 'first: 1')
            if 'first' in req.get('variables', {}):
                req['variables']['first'] = 1
            response = requests.post(self.url, json=req, headers={'Authorization': 'Bearer ' + self.secret}, timeout=30)
            return response.status_code, response.json()
        with intercept(self, tiny_pages) as (env, calls):
            self.output_case('Live version cursor pagination', ['vers', '--prod', self.name, '--output', 'json'],
                lambda r: require(expected_ids.issubset({v['ID'] for v in json.loads(r['stdout'])}) and
                                  any(c.get('variables', {}).get('after') for c in calls), 'Later versions missing'), env=env)
        with intercept(self, tiny_pages) as (env, calls):
            self.cli('Live component cursor pagination', ['components', 'copy', '--verId', self.resources['source']['versionId'],
                '--from-verId', self.resources['richVersion'], '--component', 'vex-library', '--component-version', '2', '--output', 'json'],
                env=env, check=lambda d: require(bool(d and d.get('componentId')) and any(c.get('variables', {}).get('after') for c in calls),
                                                'Later component page not read'))
        with intercept(self, tiny_pages) as (env, calls):
            self.output_case('Live attribution cursor pagination', ['report', '--type', 'attribution', '--prod', self.name,
                '--env', 'default', '--ver', 'rich-json'],
                lambda r: require(self.resources['richComponentName'] in {v['Component Name'] for v in csv.DictReader(io.StringIO(r['stdout']))}
                                  and any(c.get('variables', {}).get('after') for c in calls), 'Attribution pagination incomplete'), env=env)

    def run_expanded(self):
        for name, run in [('formats and reports', self.run_formats), ('VEX and vulnerabilities', self.run_vex),
                          ('policy outcomes', self.run_policies), ('status selection', self.run_status),
                          ('HTTP failures and polling', self.run_faults),
                          ('input and output validation', self.run_validation), ('concurrent writes', self.run_concurrency), ('cursor pagination', self.run_listing_pagination)]:
            self.assertion('Completed ' + name, run)
