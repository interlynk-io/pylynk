"""Explicit write operations; failures retain any recoverable partial result."""
from pylynk.api import mutations, queries
from pylynk.constants import COMPONENT_KINDS


class WriteError(ValueError):
    def __init__(self, message, partial=None):
        super().__init__(message)
        self.partial = partial


class WriteOperations:
    def _write(self, query, operation, field, result_field, inputs):
        response = self._make_request(query, {'input': inputs}, operation)
        if not response:
            raise WriteError(f"{operation}: request failed")
        if response.get('errors'):
            raise WriteError(str(response['errors']))
        payload = (response.get('data') or {}).get(field) or {}
        if payload.get('errors'):
            raise WriteError(str(payload['errors']))
        result = payload.get(result_field)
        if not result or not result.get('id'):
            raise WriteError(f"{operation}: API returned no {result_field} ID")
        return result

    def create_product(self, name, description=None):
        if not name or not name.strip():
            raise WriteError("Product name must not be blank")
        inputs = {'name': name}
        if description is not None:
            inputs['description'] = description
        return self._write(mutations.PRODUCT_CREATE, 'CreateProduct',
                           'projectGroupCreate', 'projectGroup', inputs)

    def _read(self, query, operation, variables):
        response = self._make_request(query, variables, operation)
        if not response or response.get('errors') or not response.get('data'):
            raise WriteError(f"{operation}: {response or 'request failed'}")
        return response['data']

    def _connection(self, query, operation, variables, extract):
        nodes, after = [], None
        while True:
            data = self._read(query, operation, dict(variables, after=after))
            connection = extract(data)
            if not connection:
                raise WriteError(f"{operation}: no accessible results")
            nodes.extend(connection.get('nodes') or [])
            page = connection.get('pageInfo') or {}
            if not page.get('hasNextPage'):
                return nodes
            cursor = page.get('endCursor')
            if not cursor or cursor == after:
                raise WriteError(f"{operation}: invalid pagination cursor")
            after = cursor

    @staticmethod
    def _unique(matches, description):
        if len(matches) != 1:
            candidates = ', '.join(str(item) for item in matches)
            raise WriteError(f"Expected one {description}; found {len(matches)}. {candidates}")
        return matches[0]

    def write_environment(self, product, environment=None):
        if not product or not product.strip():
            raise WriteError("Product name is required")
        products = self._connection(
            queries.WRITE_PRODUCTS, 'WriteProducts', {'name': product},
            lambda data: (data.get('organization') or {}).get('projectGroups'))
        selected = self._unique([p for p in products if p['name'] == product],
                                f"product named {product!r}")
        environments = self._connection(
            queries.WRITE_ENVIRONMENTS, 'WriteEnvironments', {'id': selected['id']},
            lambda data: (data.get('projectGroup') or {}).get('projects'))
        name = environment if environment is not None else 'default'
        return self._unique([e for e in environments if e['name'].lower() == name.lower()],
                            f"environment named {name!r}")

    def create_version(self, version, product=None, environment=None,
                       environment_id=None, name=None, kind='application', finalize=False, replace=False):
        if not version or not version.strip() or not kind or not kind.strip():
            raise WriteError("Version and component kind must not be blank")
        kind = kind.lower()
        if kind not in COMPONENT_KINDS:
            raise WriteError(f"Unsupported component kind {kind!r}; choose from: {', '.join(COMPONENT_KINDS)}")
        if environment_id and (product is not None or environment is not None):
            raise WriteError("Use --envId or --prod [--env], not both")
        component_name = name if name is not None else product
        if not component_name or not component_name.strip():
            raise WriteError("Component name is required with --envId")
        if not environment_id:
            environment_id = self.write_environment(product, environment)['id']
        existing = [item for item in self.write_versions(environment_id)
                    if (item.get('primaryComponent') or {}).get('version') == version]
        if existing and not replace:
            ids = ', '.join(item['id'] for item in existing)
            raise WriteError(f"Version {version!r} already exists ({ids}); use --replace to replace it explicitly")
        sbom = self._write(mutations.SBOM_CREATE, 'CreateVersion', 'sbomCreate', 'sbom',
                           {'projectId': environment_id, 'spec': 'cyclonedx', 'format': 'json'})
        try:
            inputs = {'sbomId': sbom['id'], 'name': component_name, 'kind': kind,
                      'version': version, 'primary': True}
            if replace:
                inputs['replaceVersion'] = True
            component = self._write(
                mutations.COMPONENT_CREATE, 'CreateComponent', 'componentCreate', 'component', inputs)
        except WriteError as exc:
            raise WriteError(f"Version SBOM {sbom['id']} created, but primary component failed: {exc}",
                             partial={'versionId': sbom['id'], 'environmentId': environment_id}) from exc
        result = {'versionId': sbom['id'], 'environmentId': environment_id,
                  'primaryComponentId': component['id'], 'version': version}
        if finalize:
            try:
                finalized = self.finalize_version(sbom['id'])
            except WriteError as exc:
                raise WriteError(
                    f"Version SBOM {sbom['id']} and primary component created, "
                    f"but finalization was not confirmed: {exc}", partial=result) from exc
            result['lifecycle'] = finalized['lifecycle']
        else:
            result['lifecycle'] = 'draft'
        return result

    def finalize_version(self, version_id):
        """Finalize an existing draft; never retry creation after a partial failure."""
        if not version_id:
            raise WriteError("Version ID is required for finalization")
        result = self._write(mutations.SBOM_FINALIZE, 'FinalizeVersion', 'sbomUpdate', 'sbom',
                             {'id': version_id, 'created': True})
        if result.get('lifecycle') != 'created':
            raise WriteError("API did not confirm the finalized lifecycle")
        return result

    def write_versions(self, environment_id):
        """Include drafts so manually created versions are immediately addressable."""
        versions = self._connection(
            queries.WRITE_VERSIONS, 'WriteVersions', {'id': environment_id},
            lambda data: (data.get('project') or {}).get('sbomVersions'))
        return [version for version in versions
                if version.get('lifecycle') not in ('archived', 'deleting')]

    def write_version(self, product=None, environment=None, version=None, version_id=None):
        if version_id:
            if any(value is not None for value in (product, environment, version)):
                raise WriteError("Use a version ID or product/environment/version names, not both")
            return version_id
        if not version or not version.strip():
            raise WriteError("An explicit version label or ID is required; latest is never selected")
        env = self.write_environment(product, environment)
        matches = [s for s in self.write_versions(env['id'])
                   if (s.get('primaryComponent') or {}).get('version') == version]
        return self._unique(matches, f"version named {version!r}")['id']

    def add_part(self, target_version_id, part_version_id):
        if not target_version_id or not part_version_id:
            raise WriteError("Target and part version IDs are required")
        if target_version_id == part_version_id:
            raise WriteError("A version cannot be a part of itself")
        part = self._write(mutations.PART_CREATE, 'AddPart', 'sbomPartCreate', 'sbomPart',
                           {'parentSbomId': target_version_id, 'partSbomId': part_version_id})
        return {'partLinkId': part['id'], 'versionId': target_version_id,
                'partVersionId': part_version_id}

    def copy_component(self, target_version_id, component_id=None, source_version_id=None,
                       name=None, version=None, check_duplicate=False):
        if not target_version_id:
            raise WriteError("Target version ID is required")
        if component_id:
            if any(value is not None for value in (source_version_id, name, version)):
                raise WriteError("Use --componentId or source version and component names, not both")
            source = self._read(queries.COPY_COMPONENT_BY_ID, 'CopyComponentById',
                                {'id': component_id}).get('component')
            if not source:
                raise WriteError(f"Component {component_id} not found")
        else:
            if not source_version_id or not name or not name.strip():
                raise WriteError("Source version and component name are required")
            components = self._connection(
                queries.COPY_COMPONENTS, 'CopyComponents', {'sbomId': source_version_id},
                lambda data: (data.get('sbom') or {}).get('components'))
            matches = [c for c in components if c['name'] == name and
                       (version is None or c.get('version') == version)]
            source = self._unique(matches, f"component named {name!r}")
        if check_duplicate:
            targets = self._connection(
                queries.COPY_COMPONENTS, 'CopyComponents', {'sbomId': target_version_id},
                lambda data: (data.get('sbom') or {}).get('components'))
            duplicates = [item for item in targets if item.get('name') == source.get('name')
                          and (item.get('version') or '') == (source.get('version') or '')]
            if duplicates:
                ids = ', '.join(item['id'] for item in duplicates)
                raise WriteError(f"Target already contains this component name/version ({ids}); no copy created")
        fields = ('name', 'version', 'kind', 'purl', 'cpes', 'internal', 'description',
                  'scope', 'copyright', 'group', 'properties', 'checksums', 'externalUrls')
        inputs = {key: source[key] for key in fields if source.get(key) is not None}
        if not inputs.get('name') or not inputs.get('kind'):
            raise WriteError("Source component must have a name and kind")
        if source.get('licensesExp') is not None:
            inputs['licenses'] = {'licensesExp': source['licensesExp']}
        if 'checksums' in inputs:
            inputs['checksums'] = [dict(checksum, alg=checksum['alg'].upper().replace('-', '_'))
                                   for checksum in inputs['checksums']]
        inputs.update(sbomId=target_version_id, primary=False)
        if check_duplicate:
            inputs['preventDuplicate'] = True
        created = self._write(mutations.COMPONENT_CREATE, 'CreateComponent',
                              'componentCreate', 'component', inputs)
        return {'componentId': created['id'], 'sourceComponentId': source['id'],
                'versionId': target_version_id}
