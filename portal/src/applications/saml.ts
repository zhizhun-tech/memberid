import { client, read, write, type Models } from "./transport.ts"

export function getSAMLIdentityProvider(organizationId: string) {
  return read((signal, header) =>
    client.GET("/bff/v1/organizations/{organizationId}/saml-identity-provider", {
      signal,
      params: { header, path: { organizationId } },
    })
  )
}

export function listSAMLServiceProviders(organizationId: string, after?: string) {
  return read((signal, header) =>
    client.GET("/bff/v1/organizations/{organizationId}/saml-service-providers", {
      signal,
      params: { header, query: { after, limit: 20 }, path: { organizationId } },
    })
  )
}

export function createSAMLServiceProvider(organizationId: string, body: Models["SAMLCreate"]) {
  return write((signal, header) =>
    client.POST("/bff/v1/organizations/{organizationId}/saml-service-providers", {
      signal,
      body,
      params: { header, path: { organizationId } },
    })
  )
}

export function getSAMLServiceProvider(organizationId: string, serviceProviderId: string) {
  return read((signal, header) =>
    client.GET("/bff/v1/organizations/{organizationId}/saml-service-providers/{serviceProviderId}", {
      signal,
      params: { header, path: { organizationId, serviceProviderId } },
    })
  )
}

export function replaceSAMLServiceProvider(
  organizationId: string,
  serviceProviderId: string,
  body: Models["SAMLReplacement"]
) {
  return write((signal, header) =>
    client.PUT("/bff/v1/organizations/{organizationId}/saml-service-providers/{serviceProviderId}", {
      signal,
      body,
      params: { header, path: { organizationId, serviceProviderId } },
    })
  )
}

export function retireSAMLServiceProvider(
  organizationId: string,
  serviceProviderId: string,
  body: Models["SAMLRetirement"]
) {
  return write((signal, header) =>
    client.POST(
      "/bff/v1/organizations/{organizationId}/saml-service-providers/{serviceProviderId}/retire",
      {
        signal,
        body,
        params: { header, path: { organizationId, serviceProviderId } },
      }
    )
  )
}

export function listSAMLUses(organizationId: string) {
  return read((signal, header) =>
    client.GET("/bff/v1/organizations/{organizationId}/saml-application-uses", {
      signal,
      params: { header, path: { organizationId } },
    })
  )
}

export function getSAMLUse(organizationId: string, serviceProviderId: string) {
  return read((signal, header) =>
    client.GET("/bff/v1/organizations/{organizationId}/saml-application-uses/{serviceProviderId}", {
      signal,
      params: { header, path: { organizationId, serviceProviderId } },
    })
  )
}

export function setSAMLEnrollment(
  organizationId: string,
  serviceProviderId: string,
  body: Models["ApplicationEnablement"]
) {
  return write((signal, header) =>
    client.PUT(
      "/bff/v1/organizations/{organizationId}/saml-service-providers/{serviceProviderId}/enablement",
      {
        signal,
        body,
        params: { header, path: { organizationId, serviceProviderId } },
      }
    )
  )
}

export function inspectEnrolledSAMLNameID(
  organizationId: string,
  serviceProviderId: string,
  memberId: string
) {
  return read((signal, header) =>
    client.GET(
      "/bff/v1/organizations/{organizationId}/saml-application-uses/{serviceProviderId}/name-ids/{memberId}",
      {
        signal,
        params: { header, path: { organizationId, serviceProviderId, memberId } },
      }
    )
  )
}

export function allocateEnrolledSAMLNameID(
  organizationId: string,
  serviceProviderId: string,
  memberId: string,
  body: Models["SAMLNameIDAllocation"]
) {
  return write((signal, header) =>
    client.PUT(
      "/bff/v1/organizations/{organizationId}/saml-application-uses/{serviceProviderId}/name-ids/{memberId}",
      {
        signal,
        body,
        params: { header, path: { organizationId, serviceProviderId, memberId } },
      }
    )
  )
}

export function getSAMLAuthenticationPolicy(organizationId: string, applicationId: string) {
  return read((signal, header) =>
    client.GET(
      "/bff/v1/organizations/{organizationId}/saml-service-providers/{applicationId}/authentication-policy",
      {
        signal,
        params: { header, path: { organizationId, applicationId } },
      }
    )
  )
}

export function setSAMLAuthenticationPolicy(
  organizationId: string,
  applicationId: string,
  body: Models["ApplicationAuthentication"]
) {
  return write((signal, header) =>
    client.PUT(
      "/bff/v1/organizations/{organizationId}/saml-service-providers/{applicationId}/authentication-policy",
      {
        signal,
        body,
        params: { header, path: { organizationId, applicationId } },
      }
    )
  )
}

export function getSAMLAdmission(organizationId: string, applicationId: string) {
  return read((signal, header) =>
    client.GET(
      "/bff/v1/organizations/{organizationId}/saml-service-providers/{applicationId}/member-admission",
      {
        signal,
        params: { header, path: { organizationId, applicationId } },
      }
    )
  )
}

export function putSAMLAdmission(
  organizationId: string,
  applicationId: string,
  body: Models["AdmissionChange"]
) {
  return write((signal, header) =>
    client.PUT(
      "/bff/v1/organizations/{organizationId}/saml-service-providers/{applicationId}/member-admission",
      {
        signal,
        body,
        params: { header, path: { organizationId, applicationId } },
      }
    )
  )
}

export function evaluateSAMLAdmission(organizationId: string, applicationId: string, memberId: string) {
  return read((signal, header) =>
    client.GET(
      "/bff/v1/organizations/{organizationId}/saml-service-providers/{applicationId}/member-admission/members/{memberId}",
      {
        signal,
        params: { header, path: { organizationId, applicationId, memberId } },
      }
    )
  )
}
