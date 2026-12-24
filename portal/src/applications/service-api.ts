import { client, read, write, type Models } from "./transport.ts"

export function continuingPolicies(organizationId: string) {
  return read((signal, header) =>
    client.GET("/bff/v1/organizations/{organizationId}/continuing-delegations", {
      signal, params: { header, path: { organizationId } },
    })
  )
}

export function proposePolicy(organizationId: string, body: Models["ContinuingPolicyInput"]) {
  return write((signal, header) =>
    client.POST("/bff/v1/organizations/{organizationId}/continuing-delegations", {
      signal, body, params: { header, path: { organizationId } },
    })
  )
}

export function decidePolicy(organizationId: string, id: string, body: Models["ContinuingDecision"]) {
  return write((signal, header) =>
    client.PUT("/bff/v1/organizations/{organizationId}/continuing-delegations/{id}", {
      signal, body, params: { header, path: { organizationId, id } },
    })
  )
}

export function listAccounts(organizationId: string, after?: string) {
  return read((signal, header) =>
    client.GET("/bff/v1/organizations/{organizationId}/service-accounts", {
      signal,
      params: { header, path: { organizationId }, query: { after } },
    })
  )
}

export function createAccount(organizationId: string, body: Models["CreateServiceAccount"]) {
  return write((signal, header) =>
    client.POST("/bff/v1/organizations/{organizationId}/service-accounts", {
      signal,
      body,
      params: { header, path: { organizationId } },
    })
  )
}

export function getAccount(organizationId: string, serviceAccountId: string) {
  return read((signal, header) =>
    client.GET("/bff/v1/organizations/{organizationId}/service-accounts/{serviceAccountId}", {
      signal,
      params: { header, path: { organizationId, serviceAccountId } },
    })
  )
}

export function updateAccount(organizationId: string, serviceAccountId: string, body: Models["ServiceAccountChange"]) {
  return write((signal, header) =>
    client.PATCH("/bff/v1/organizations/{organizationId}/service-accounts/{serviceAccountId}", {
      signal,
      body,
      params: { header, path: { organizationId, serviceAccountId } },
    })
  )
}

export function getActivity(organizationId: string, id: string) {
  return read((signal, header) =>
    client.GET("/bff/v1/organizations/{organizationId}/service-activity/{id}", {
      signal,
      params: { header, path: { organizationId, id } },
    })
  )
}

export function getEnrollment(organizationId: string, id: string) {
  return read((signal, header) =>
    client.GET("/bff/v1/organizations/{organizationId}/service-enrollments/{id}", {
      signal,
      params: { header, path: { organizationId, id } },
    })
  )
}

export function enroll(organizationId: string, id: string, body: Models["ServiceEnrollmentChange"]) {
  return write((signal, header) =>
    client.POST("/bff/v1/organizations/{organizationId}/service-enrollments/{id}", {
      signal,
      body,
      params: { header, path: { organizationId, id } },
    })
  )
}

const batches = "/bff/v1/organizations/{organizationId}/service-grant-batches/{resourceId}" as const
const batch = `${batches}/{id}` as const

export function previewBatch(organizationId: string, resourceId: string, body: Models["ServiceGrantBatchInput"]) {
  return read((signal, header) =>
    client.POST(batches, {
      signal, body, params: { header: { ...header, Origin: window.location.origin }, path: { organizationId, resourceId } },
    })
  )
}

export function approveBatch(organizationId: string, resourceId: string, id: string, body: Models["ServiceGrantBatchApproval"]) {
  return write((signal, header) =>
    client.PUT(batch, { signal, body, params: { header, path: { organizationId, resourceId, id } } })
  )
}

export function batchReceipt(organizationId: string, resourceId: string, id: string) {
  return read((signal, header) =>
    client.GET(batch, { signal, params: { header, path: { organizationId, resourceId, id } } })
  )
}

export function getGrant(organizationId: string, id: string, resourceId: string) {
  return read((signal, header) =>
    client.GET("/bff/v1/organizations/{organizationId}/service-grants/{id}/{resourceId}", {
      signal,
      params: { header, path: { organizationId, id, resourceId } },
    })
  )
}

export function setGrant(organizationId: string, id: string, resourceId: string, body: Models["ServiceGrantChange"]) {
  return write((signal, header) =>
    client.PUT("/bff/v1/organizations/{organizationId}/service-grants/{id}/{resourceId}", {
      signal,
      body,
      params: { header, path: { organizationId, id, resourceId } },
    })
  )
}

export function getHost(organizationId: string, serviceAccountId: string, clientId: string) {
  return read((signal, header) =>
    client.GET("/bff/v1/organizations/{organizationId}/service-accounts/{serviceAccountId}/hosts/{clientId}", {
      signal,
      params: { header, path: { organizationId, serviceAccountId, clientId } },
    })
  )
}

export function setHost(organizationId: string, serviceAccountId: string, clientId: string, body: Models["ServiceAccessChange"]) {
  return write((signal, header) =>
    client.PUT("/bff/v1/organizations/{organizationId}/service-accounts/{serviceAccountId}/hosts/{clientId}", {
      signal,
      body,
      params: { header, path: { organizationId, serviceAccountId, clientId } },
    })
  )
}

export function getAccess(organizationId: string, clientId: string) {
  return read((signal, header) =>
    client.GET("/bff/v1/organizations/{organizationId}/application-identities/{clientId}/service-access", {
      signal,
      params: { header, path: { organizationId, clientId } },
    })
  )
}

export function setAccess(organizationId: string, clientId: string, body: Models["ServiceAccessChange"]) {
  return write((signal, header) =>
    client.PUT("/bff/v1/organizations/{organizationId}/application-identities/{clientId}/service-access", {
      signal,
      body,
      params: { header, path: { organizationId, clientId } },
    })
  )
}

export function getAppKeys(organizationId: string, clientId: string) {
  return read((signal, header) =>
    client.GET("/bff/v1/organizations/{organizationId}/oidc-applications/{clientId}/service-keys", {
      signal,
      params: { header, path: { organizationId, clientId } },
    })
  )
}

export function changeAppKey(organizationId: string, clientId: string, body: Models["ServiceKeyChange"]) {
  return write((signal, header) =>
    client.POST("/bff/v1/organizations/{organizationId}/oidc-applications/{clientId}/service-keys", {
      signal,
      body,
      params: { header, path: { organizationId, clientId } },
    })
  )
}

export function getAccountKeys(organizationId: string, serviceAccountId: string) {
  return read((signal, header) =>
    client.GET("/bff/v1/organizations/{organizationId}/service-accounts/{serviceAccountId}/service-keys", {
      signal,
      params: { header, path: { organizationId, serviceAccountId } },
    })
  )
}

export function changeAccountKey(organizationId: string, serviceAccountId: string, body: Models["ServiceKeyChange"]) {
  return write((signal, header) =>
    client.POST("/bff/v1/organizations/{organizationId}/service-accounts/{serviceAccountId}/service-keys", {
      signal,
      body,
      params: { header, path: { organizationId, serviceAccountId } },
    })
  )
}
