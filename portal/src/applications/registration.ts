import { client, read, write, type Models } from "./transport.ts"

export function listOIDCApplications() {
  return read((signal, header) =>
    client.GET("/bff/v1/oidc-applications", {
      signal,
      params: { header },
    })
  )
}

export function createOIDCApplication(body: Models["OIDCRegistration"]) {
  return write((signal, header) =>
    client.POST("/bff/v1/oidc-applications", {
      signal,
      body,
      params: { header },
    })
  )
}

export function updateOIDCApplication(clientId: string, body: Models["OIDCApplicationChange"]) {
  return write((signal, header) =>
    client.PATCH("/bff/v1/oidc-applications/{clientId}", {
      signal,
      body,
      params: { header, path: { clientId } },
    })
  )
}

export function rotateOIDCSecret(clientId: string, body: Models["ApplicationRevision"]) {
  return write((signal, header) =>
    client.POST("/bff/v1/oidc-applications/{clientId}/rotate-secret", {
      signal,
      body,
      params: { header, path: { clientId } },
    })
  )
}

export function listOwnedOIDCApplications(organizationId: string) {
  return read((signal, header) =>
    client.GET("/bff/v1/organizations/{organizationId}/oidc-applications", {
      signal,
      params: { header, path: { organizationId } },
    })
  )
}

export function createOwnedOIDCApplication(organizationId: string, body: Models["OIDCRegistration"]) {
  return write((signal, header) =>
    client.POST("/bff/v1/organizations/{organizationId}/oidc-applications", {
      signal,
      body,
      params: { header, path: { organizationId } },
    })
  )
}

export function updateOwnedOIDCApplication(
  organizationId: string,
  clientId: string,
  body: Models["OIDCApplicationChange"]
) {
  return write((signal, header) =>
    client.PATCH("/bff/v1/organizations/{organizationId}/oidc-applications/{clientId}", {
      signal,
      body,
      params: { header, path: { organizationId, clientId } },
    })
  )
}

export function rotateOwnedOIDCSecret(
  organizationId: string,
  clientId: string,
  body: Models["ApplicationRevision"]
) {
  return write((signal, header) =>
    client.POST("/bff/v1/organizations/{organizationId}/oidc-applications/{clientId}/rotate-secret", {
      signal,
      body,
      params: { header, path: { organizationId, clientId } },
    })
  )
}

export function setOIDCStatus(organizationId: string, clientId: string, body: Models["OIDCStatusChange"]) {
  return write((signal, header) =>
    client.PUT("/bff/v1/organizations/{organizationId}/oidc-applications/{clientId}/status", {
      signal,
      body,
      params: { header, path: { organizationId, clientId } },
    })
  )
}

export function getOIDCAudience(organizationId: string, clientId: string) {
  return read((signal, header) =>
    client.GET("/bff/v1/organizations/{organizationId}/oidc-applications/{clientId}/audience", {
      signal,
      params: { header, path: { organizationId, clientId } },
    })
  )
}

export function setOIDCAudience(
  organizationId: string,
  clientId: string,
  body: Models["OIDCAudienceChange"]
) {
  return write((signal, header) =>
    client.PUT("/bff/v1/organizations/{organizationId}/oidc-applications/{clientId}/audience", {
      signal,
      body,
      params: { header, path: { organizationId, clientId } },
    })
  )
}

export function listLogoutDestinations() {
  return read((signal, header) =>
    client.GET("/bff/v1/oidc-private-logout-destinations", {
      signal,
      params: { header },
    })
  )
}

export function createLogoutDestination(body: Models["LogoutDestinationCreate"]) {
  return write((signal, header) =>
    client.POST("/bff/v1/oidc-private-logout-destinations", {
      signal,
      body,
      params: { header },
    })
  )
}

export function replaceLogoutDestination(id: string, body: Models["LogoutDestinationUpdate"]) {
  return write((signal, header) =>
    client.PUT("/bff/v1/oidc-private-logout-destinations/{id}", {
      signal,
      body,
      params: { header, path: { id } },
    })
  )
}

export function deleteLogoutDestination(id: string, body: Models["ApplicationRevision"]) {
  return write((signal, header) =>
    client.DELETE("/bff/v1/oidc-private-logout-destinations/{id}", {
      signal,
      body,
      params: { header, path: { id } },
    })
  )
}
