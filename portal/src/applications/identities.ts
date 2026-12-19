import { client, read, write, type Models } from "./transport.ts"

export function getApplicationIdentity(organizationId: string, clientId: string) {
  return read((signal, header) =>
    client.GET("/bff/v1/organizations/{organizationId}/application-identities/{clientId}", {
      signal,
      params: { header, path: { organizationId, clientId } },
    })
  )
}

export function setApplicationAdministrator(
  organizationId: string,
  clientId: string,
  body: Models["ApplicationEnablement"]
) {
  return write((signal, header) =>
    client.PUT("/bff/v1/organizations/{organizationId}/application-identities/{clientId}/administrator", {
      signal,
      body,
      params: { header, path: { organizationId, clientId } },
    })
  )
}

export function setDirectoryProvisioning(
  organizationId: string,
  clientId: string,
  body: Models["ApplicationEnablement"]
) {
  return write((signal, header) =>
    client.PUT(
      "/bff/v1/organizations/{organizationId}/application-identities/{clientId}/directory-provisioning",
      {
        signal,
        body,
        params: { header, path: { organizationId, clientId } },
      }
    )
  )
}

export function getDirectoryAccess(organizationId: string, clientId: string, providerId: string) {
  return read((signal, header) =>
    client.GET(
      "/bff/v1/organizations/{organizationId}/application-identities/{clientId}/directory-access/{providerId}",
      {
        signal,
        params: { header, path: { organizationId, clientId, providerId } },
      }
    )
  )
}

export function setDirectoryAccess(
  organizationId: string,
  clientId: string,
  providerId: string,
  body: Models["DirectoryAccessChange"]
) {
  return write((signal, header) =>
    client.PUT(
      "/bff/v1/organizations/{organizationId}/application-identities/{clientId}/directory-access/{providerId}",
      {
        signal,
        body,
        params: { header, path: { organizationId, clientId, providerId } },
      }
    )
  )
}
