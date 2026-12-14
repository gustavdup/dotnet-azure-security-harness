// Guidance for the infra owner (infra/): turn off SCM and FTP basic-auth publishing on EVERY App Service and
// Function App, including slots. Publish-profile deploys may not record a caller identity in
// the Activity Log (VERIFY), so rule W-3 cannot tell them from a pipeline deploy. The pr-gate
// check PR-07-BASICAUTH fails when a Microsoft.Web/sites resource in infra/ lacks both children.
//
// Copy the two child resources next to each site (and each slot) in infra/*.bicep:
param siteName string

resource site 'Microsoft.Web/sites@2023-12-01' existing = {
  name: siteName
}

resource scm 'Microsoft.Web/sites/basicPublishingCredentialsPolicies@2023-12-01' = {
  parent: site
  name: 'scm'
  properties: {
    allow: false
  }
}

resource ftp 'Microsoft.Web/sites/basicPublishingCredentialsPolicies@2023-12-01' = {
  parent: site
  name: 'ftp'
  properties: {
    allow: false
  }
}
