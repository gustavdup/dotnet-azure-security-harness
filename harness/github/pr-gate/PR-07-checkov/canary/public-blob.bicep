// Canary for the harness custom Checkov checks (PR-07). Never deployed. The iac job scans this
// file first and stops with a configuration error unless HX_AZURE_1 fails on it: Checkov does
// not complain when --external-checks-dir is wrong or empty, it just runs without the check.
resource canary 'Microsoft.Storage/storageAccounts@2023-05-01' = {
  name: 'harnesscanary'
  location: 'westeurope'
  sku: { name: 'Standard_LRS' }
  kind: 'StorageV2'
  properties: {
    allowBlobPublicAccess: true
    minimumTlsVersion: 'TLS1_2'
  }
}
