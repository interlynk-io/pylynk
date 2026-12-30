# Copyright 2025 Interlynk.io
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""GraphQL queries for PyLynk API."""

VEX_STATUSES_LIST = """
query GetVexStatuses {
  vexStatuses {
    id
    name
  }
}
"""

VEX_JUSTIFICATIONS_LIST = """
query GetVexJustifications {
  vexJustifications {
    id
    name
  }
}
"""

CDX_RESPONSES_LIST = """
query GetCdxResponses {
  cdxResponses {
    id
    name
  }
}
"""

# Query to get the total count of products
PRODUCTS_TOTAL_COUNT = """
query GetProductsCount($name: String, $enabled: Boolean) {
  organization {
    productNodes: projectGroups(
      search: $name
      enabled: $enabled
      orderBy: { field: PROJECT_GROUPS_UPDATED_AT, direction: DESC }
    ) {
      prodCount: totalCount
    }
  }
}
"""

# Query to get the list of products with details
PRODUCTS_LIST = """
query GetProducts($first: Int) {
  organization {
    productNodes: projectGroups(
      enabled: true
      first: $first
      orderBy: { field: PROJECT_GROUPS_UPDATED_AT, direction: DESC }
    ) {
      prodCount: totalCount
      products: nodes {
        id
        name
        updatedAt
        enabled
        environments: projects {
          nodes {
            id: id
            name: name
            versions: sboms {
              id
              vulnRunStatus
              updatedAt
              primaryComponent {
                name
                version
              }
            }
          }
        }
      }
    }
  }
}
"""

# Lightweight query for listing products (no nested environments/versions)
PRODUCTS_LIST_LITE = """
query GetProductsLite($first: Int) {
  organization {
    productNodes: projectGroups(
      enabled: true
      first: $first
      orderBy: { field: PROJECT_GROUPS_UPDATED_AT, direction: DESC }
    ) {
      prodCount: totalCount
      products: nodes {
        id
        name
        updatedAt
        environments: projects {
          nodes {
            versions: sboms {
              id
            }
          }
        }
      }
    }
  }
}
"""

# Query to download an SBOM (current server format)
SBOM_DOWNLOAD = """
query downloadSbom($projectId: Uuid, $sbomId: Uuid!, $includeVulns: Boolean,
                   $spec: SbomSpec, $specVersion: String, $original: Boolean, $package: Boolean,
                   $lite: Boolean, $excludeParts: Boolean,
                   $supportLevelOnly: Boolean, $includeSupportStatus: Boolean,
                   $requireCompleted: [SbomProcessingStageEnum!]) {
  sbom(projectId: $projectId, sbomId: $sbomId) {
    download(
      sbomId: $sbomId
      includeVulns: $includeVulns
      spec: $spec
      specVersion: $specVersion
      original: $original
      dontPackageSbom: $package
      lite: $lite
      excludeParts: $excludeParts
      supportLevelOnly: $supportLevelOnly
      includeSupportStatus: $includeSupportStatus
      requireCompleted: $requireCompleted
    ) {
      ready
      content
      contentType
      filename
      processingStatus {
        automation
        vulnScan
        policyScan
      }
    }
  }
}
"""

# Query to download an SBOM (future format with sbomDownload resolver)
SBOM_DOWNLOAD_NEW = """
query downloadSbom($projectId: Uuid, $sbomId: Uuid, $projectName: String,
                   $projectGroupName: String, $versionName: String,
                   $includeVulns: Boolean, $spec: SbomSpec, $specVersion: String, $original: Boolean,
                   $package: Boolean, $lite: Boolean, $excludeParts: Boolean,
                   $supportLevelOnly: Boolean, $includeSupportStatus: Boolean,
                   $requireCompleted: [SbomProcessingStageEnum!]) {
  sbom(projectId: $projectId, sbomId: $sbomId, projectName: $projectName,
       projectGroupName: $projectGroupName, versionName: $versionName) {
    download(
      sbomId: $sbomId
      includeVulns: $includeVulns
      spec: $spec
      specVersion: $specVersion
      original: $original
      dontPackageSbom: $package
      lite: $lite
      excludeParts: $excludeParts
      supportLevelOnly: $supportLevelOnly
      includeSupportStatus: $includeSupportStatus
      requireCompleted: $requireCompleted
    ) {
      ready
      content
      contentType
      filename
      processingStatus {
        automation
        vulnScan
        policyScan
      }
      __typename
    }
    __typename
  }
}
"""

# Query to find a product by name (targeted, avoids fetching all products)
PRODUCT_BY_NAME = """
query GetProductByName($name: String!, $first: Int) {
  organization {
    productNodes: projectGroups(
      search: $name
      enabled: true
      first: $first
    ) {
      products: nodes {
        id
        name
        environments: projects {
          nodes {
            id
            name
            versions: sboms {
              id
              vulnRunStatus
              createdAt
              updatedAt
              primaryComponent {
                name
                version
              }
            }
          }
        }
      }
    }
  }
}
"""

# Query to get a specific product by ID
PRODUCT_BY_ID = """
query GetProductById($id: ID!) {
  organization {
    productNodes: projectGroups(
      ids: [$id]
      enabled: true
      first: 1
    ) {
      products: nodes {
        id
        name
        environments: projects {
          nodes {
            id
            name
          }
        }
      }
    }
  }
}
"""

# Query to get attribution data for a specific SBOM (without license text)
ATTRIBUTIONS_QUERY = """
query GetAttributionsData($sbomId: Uuid!, $internal: Boolean, $primary: Boolean,
    $licenseType: AttributionLicenseTypeEnum, $includeParts: Boolean,
    $dedupe: Boolean, $search: String, $orderBy: AttributionComponentOrderByInput,
    $first: Int, $last: Int, $after: String, $before: String,
    $licenses: [String!], $direct: Boolean, $partIds: [Uuid!], $ids: [ID!]) {
  attributions(
    sbomId: $sbomId
    internal: $internal
    primary: $primary
    licenseType: $licenseType
    licenses: $licenses
    includeParts: $includeParts
    direct: $direct
    partIds: $partIds
    dedupe: $dedupe
    search: $search
    orderBy: $orderBy
    first: $first
    last: $last
    after: $after
    before: $before
    ids: $ids
  ) {
    totalCount
    nodes {
      id
      attribution {
        licensesExp
        declaredLicensesExp
        copyright
        notice
      }
      components {
        id
        name
        version
        sbomId
        patches {
          url
          content
        }
      }
    }
    pageInfo {
      endCursor
      hasNextPage
      hasPreviousPage
      startCursor
    }
  }
}
"""

# Query to get attribution data with license text included
ATTRIBUTIONS_WITH_TEXT_QUERY = """
query GetAttributionsData($sbomId: Uuid!, $internal: Boolean, $primary: Boolean,
    $licenseType: AttributionLicenseTypeEnum, $includeParts: Boolean,
    $dedupe: Boolean, $search: String, $orderBy: AttributionComponentOrderByInput,
    $first: Int, $last: Int, $after: String, $before: String,
    $licenses: [String!], $direct: Boolean, $partIds: [Uuid!], $ids: [ID!]) {
  attributions(
    sbomId: $sbomId
    internal: $internal
    primary: $primary
    licenseType: $licenseType
    licenses: $licenses
    includeParts: $includeParts
    direct: $direct
    partIds: $partIds
    dedupe: $dedupe
    search: $search
    orderBy: $orderBy
    first: $first
    last: $last
    after: $after
    before: $before
    ids: $ids
  ) {
    totalCount
    nodes {
      id
      attribution {
        licensesExp
        declaredLicensesExp
        copyright
        notice
        licensesText {
          key
          value
        }
      }
      components {
        id
        name
        version
        sbomId
        patches {
          url
          content
        }
      }
    }
    pageInfo {
      endCursor
      hasNextPage
      hasPreviousPage
      startCursor
    }
  }
}
"""

# Query to get vulnerabilities for a specific SBOM
VULNS_LIST = """
query GetVulnProductDetails($projectId: Uuid!, $sbomId: Uuid!, $first: Int, $after: String) {
  sbom(projectId: $projectId, sbomId: $sbomId) {
    vulns(sbomId: $sbomId, first: $first, after: $after) {
      totalCount
      pageInfo {
        hasNextPage
        endCursor
      }
      nodes {
        id
        isPart
        createdAt
        fixedIn
        vexStatus {
          id
          name
        }
        vuln {
          id
          vulnId
          source
          updatedAt
          publishedAt
          lastModifiedAt
          cvssScore
          nvdAliasId
          sev
          cvssVector
          vulnInfo {
            kev
            epssScore
            epssPercentile
            cwes
          }
        }
        vexJustification {
          id
          name
        }
        impact
        detail
        note
        actionStmt
        cdxResponse {
          id
          name
        }
        fixedVersions
        component {
          name
          version
          kind
          ecosystem
          sbom {
            projectVersion
            project {
              projectGroup {
                name
              }
            }
          }
        }
      }
    }
  }
}
"""

# Query to get the aggregate policy gate verdict for an SBOM
SBOM_POLICY_GATE = """
query GetSbomPolicyGate($sbomId: Uuid!, $failOn: PolicyGateFailOnEnum, $policyId: Uuid, $policyName: String) {
  sbomPolicyGate(sbomId: $sbomId, failOn: $failOn, policyId: $policyId, policyName: $policyName) {
    status
    policyRunStatus
    evaluatedAt
    counts {
      total
      failed
      warned
      passed
      errored
      skipped
    }
    violatingPolicies {
      policyId
      policyName
      resultType
      violationsCount
    }
  }
}
"""


WRITE_PRODUCTS = """
query WriteProducts($name: String!, $after: String) {
  organization {
    projectGroups(search: $name, first: 100, after: $after) {
      nodes { id name }
      pageInfo { hasNextPage endCursor }
    }
  }
}
"""

WRITE_ENVIRONMENTS = """
query WriteEnvironments($id: Uuid!, $after: String) {
  projectGroup(id: $id) {
    projects(first: 100, after: $after) {
      nodes { id name }
      pageInfo { hasNextPage endCursor }
    }
  }
}
"""


COPY_COMPONENT_FIELDS = """
  id name version kind purl cpes internal description scope copyright group
  licensesExp properties checksums { alg content } externalUrls { name url }
"""

COPY_COMPONENT_BY_ID = """
query CopyComponentById($id: Uuid!) {
  component(id: $id) {
""" + COPY_COMPONENT_FIELDS + """
  }
}
"""

COPY_COMPONENTS = """
query CopyComponents($sbomId: Uuid!, $after: String) {
  sbom(sbomId: $sbomId) {
    components(sbomId: $sbomId, includeParts: false, first: 100, after: $after) {
      nodes {
""" + COPY_COMPONENT_FIELDS + """
      }
      pageInfo { hasNextPage endCursor }
    }
  }
}
"""


WRITE_VERSIONS = """
query WriteVersions($id: Uuid!, $after: String) {
  project(id: $id) {
    sbomVersions(first: 100, after: $after) {
      nodes {
        id lifecycle updatedAt
        primaryComponent { id name version }
      }
      pageInfo { hasNextPage endCursor }
    }
  }
}
"""

# Resolve an explicit version without substituting the latest version.
SBOM_CONTEXT = """
query GetSbomContext($sbomId: Uuid!) {
  sbom(sbomId: $sbomId) {
    id
    vulnRunStatus
    project { id }
  }
}
"""

# Maintenance windows and announcements visible now (public; pylynk prints
# them on stderr before each API command).
PLATFORM_NOTICES = """
query PlatformNotices {
  platformNotices {
    serverTime
    notices {
      __typename id kind status visibleFrom visibleUntil withdrawnAt description
      ... on MaintenanceNotice { startsAt endsAt }
      ... on Announcement { title linkUrl hideAfter }
    }
  }
}
"""
