import { client, read, write, type Models } from "./transport.ts"

export function listAPIResources(organizationId: string) {
  return read((signal, header) =>
    client.GET("/bff/v1/organizations/{organizationId}/api-resources", {
      signal,
      params: { header, path: { organizationId } },
    })
  )
}

export function createAPIResource(organizationId: string, body: Models["APIResourceRegistration"]) {
  return write((signal, header) =>
    client.POST("/bff/v1/organizations/{organizationId}/api-resources", {
      signal,
      body,
      params: { header, path: { organizationId } },
    })
  )
}

export function getAPIResource(organizationId: string, resourceId: string) {
  return read((signal, header) =>
    client.GET("/bff/v1/organizations/{organizationId}/api-resources/{resourceId}", {
      signal,
      params: { header, path: { organizationId, resourceId } },
    })
  )
}

export function updateAPIResource(
  organizationId: string,
  resourceId: string,
  body: Models["APIResourceChange"]
) {
  return write((signal, header) =>
    client.PATCH("/bff/v1/organizations/{organizationId}/api-resources/{resourceId}", {
      signal,
      body,
      params: { header, path: { organizationId, resourceId } },
    })
  )
}

export function changeAPIResourceLifecycle(
  organizationId: string,
  resourceId: string,
  body: Models["APIResourceOperation"]
) {
  return write((signal, header) =>
    client.POST("/bff/v1/organizations/{organizationId}/api-resources/{resourceId}/lifecycle", {
      signal,
      body,
      params: { header, path: { organizationId, resourceId } },
    })
  )
}

export function listAPIVerifiers(organizationId: string, resourceId: string) {
  return read((signal, header) =>
    client.GET("/bff/v1/organizations/{organizationId}/api-resources/{resourceId}/verifiers", {
      signal,
      params: { header, path: { organizationId, resourceId } },
    })
  )
}

export function createAPIVerifier(
  organizationId: string,
  resourceId: string,
  body: Models["APIVerifierCommand"]
) {
  return write((signal, header) =>
    client.POST("/bff/v1/organizations/{organizationId}/api-resources/{resourceId}/verifiers", {
      signal,
      body,
      params: { header, path: { organizationId, resourceId } },
    })
  )
}

export function getAPIConsentPolicy(organizationId: string) {
  return read((signal, header) =>
    client.GET("/bff/v1/organizations/{organizationId}/api-consent-policy", {
      signal,
      params: { header, path: { organizationId } },
    })
  )
}

export function setAPIConsentPolicy(organizationId: string, body: Models["APIConsentPolicyChange"]) {
  return write((signal, header) =>
    client.PUT("/bff/v1/organizations/{organizationId}/api-consent-policy", {
      signal,
      body,
      params: { header, path: { organizationId } },
    })
  )
}

export function listApplicationConsents(
  organizationId: string,
  clientId: string,
  source: Models["ApplicationConsents"]["source"],
  after?: string
) {
  return read((signal, header) =>
    client.GET("/bff/v1/organizations/{organizationId}/api-consents/{clientId}", {
      signal,
      params: { header, path: { organizationId, clientId }, query: { source, after } },
    })
  )
}

export function withdrawApplicationConsent(
  organizationId: string,
  clientId: string,
  body: Models["ConsentWithdrawal"]
) {
  return write((signal, header) =>
    client.POST("/bff/v1/organizations/{organizationId}/api-consents/{clientId}/withdraw", {
      signal,
      body,
      params: { header, path: { organizationId, clientId } },
    })
  )
}

export function checkApplication(organizationId: string, clientId: string, after?: string) {
  return read((signal, header) =>
    client.GET("/bff/v1/organizations/{organizationId}/applications/{clientId}/configuration-check", {
      signal,
      params: { header, path: { organizationId, clientId }, query: { after } },
    })
  )
}

export function listAPIAccess(organizationId: string, q?: string, authority?: string, after?: string) {
  return read((signal, header) =>
    client.GET("/bff/v1/organizations/{organizationId}/api-access", {
      signal,
      params: { header, path: { organizationId }, query: { q, authority, after } },
    })
  )
}

export function listApplicationPermissions(organizationId: string, clientId: string, after?: string) {
  return read((signal, header) =>
    client.GET("/bff/v1/organizations/{organizationId}/api-access/{clientId}", {
      signal,
      params: { header, path: { organizationId, clientId }, query: { after } },
    })
  )
}

export function getAPIAccess(organizationId: string, clientId: string, resourceId: string) {
  return read((signal, header) =>
    client.GET("/bff/v1/organizations/{organizationId}/api-access/{clientId}/{resourceId}", {
      signal,
      params: { header, path: { organizationId, clientId, resourceId } },
    })
  )
}

export function putAPIAccess(
  organizationId: string,
  clientId: string,
  resourceId: string,
  body: Models["APIAccessChange"]
) {
  return write((signal, header) =>
    client.PUT("/bff/v1/organizations/{organizationId}/api-access/{clientId}/{resourceId}", {
      signal,
      body,
      params: { header, path: { organizationId, clientId, resourceId } },
    })
  )
}

export function previewMemberAPIAccess(
  organizationId: string,
  clientId: string,
  resourceId: string,
  memberId: string,
  body: Models["APIAccessChange"]
) {
  return write((signal, header) =>
    client.POST(
      "/bff/v1/organizations/{organizationId}/api-access/{clientId}/{resourceId}/preview/{memberId}",
      {
        signal,
        body,
        params: { header, path: { organizationId, clientId, resourceId, memberId } },
      }
    )
  )
}

export function createAPIDelegation(organizationId: string, body: Models["APIDelegationProposal"]) {
  return write((signal, header) =>
    client.POST("/bff/v1/organizations/{organizationId}/api-delegations", {
      signal,
      body,
      params: { header, path: { organizationId } },
    })
  )
}

export function getAPIDelegation(organizationId: string, delegationId: string) {
  return read((signal, header) =>
    client.GET("/bff/v1/organizations/{organizationId}/api-delegations/{delegationId}", {
      signal,
      params: { header, path: { organizationId, delegationId } },
    })
  )
}

export function replaceAPIDelegation(
  organizationId: string,
  delegationId: string,
  body: Models["APIDelegationDecision"]
) {
  return write((signal, header) =>
    client.PUT("/bff/v1/organizations/{organizationId}/api-delegations/{delegationId}", {
      signal,
      body,
      params: { header, path: { organizationId, delegationId } },
    })
  )
}
