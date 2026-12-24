import { client, read, write, type Models } from "./transport.ts"

export function listOIDCUses(organizationId: string) {
  return read((signal, header) =>
    client.GET("/bff/v1/organizations/{organizationId}/oidc-application-uses", {
      signal,
      params: { header, path: { organizationId } },
    })
  )
}

export function getOIDCUse(organizationId: string, clientId: string) {
  return read((signal, header) =>
    client.GET("/bff/v1/organizations/{organizationId}/oidc-application-uses/{clientId}", {
      signal,
      params: { header, path: { organizationId, clientId } },
    })
  )
}

export function setOIDCEnrollment(
  organizationId: string,
  clientId: string,
  body: Models["ApplicationEnablement"]
) {
  return write((signal, header) =>
    client.PUT("/bff/v1/organizations/{organizationId}/oidc-applications/{clientId}/enablement", {
      signal,
      body,
      params: { header, path: { organizationId, clientId } },
    })
  )
}

export function getOIDCSignInDefault(organizationId: string) {
  return read((signal, header) =>
    client.GET("/bff/v1/organizations/{organizationId}/oidc-sign-in-policy", {
      signal,
      params: { header, path: { organizationId } },
    })
  )
}

export function setOIDCSignInDefault(organizationId: string, body: Models["OIDCSignInDefault"]) {
  return write((signal, header) =>
    client.PUT("/bff/v1/organizations/{organizationId}/oidc-sign-in-policy", {
      signal,
      body,
      params: { header, path: { organizationId } },
    })
  )
}

export function getOIDCEmailSharing(organizationId: string, clientId: string) {
  return read((signal, header) =>
    client.GET("/bff/v1/organizations/{organizationId}/oidc-applications/{clientId}/email-sharing", {
      signal,
      params: { header, path: { organizationId, clientId } },
    })
  )
}

export function setOIDCEmailSharing(
  organizationId: string,
  clientId: string,
  body: Models["OIDCEmailSharing"]
) {
  return write((signal, header) =>
    client.PUT("/bff/v1/organizations/{organizationId}/oidc-applications/{clientId}/email-sharing", {
      signal,
      body,
      params: { header, path: { organizationId, clientId } },
    })
  )
}

export function getOIDCSignInPolicy(organizationId: string, clientId: string) {
  return read((signal, header) =>
    client.GET("/bff/v1/organizations/{organizationId}/oidc-applications/{clientId}/sign-in-policy", {
      signal,
      params: { header, path: { organizationId, clientId } },
    })
  )
}

export function setOIDCSignInPolicy(
  organizationId: string,
  clientId: string,
  body: Models["OIDCSignInChoice"]
) {
  return write((signal, header) =>
    client.PUT("/bff/v1/organizations/{organizationId}/oidc-applications/{clientId}/sign-in-policy", {
      signal,
      body,
      params: { header, path: { organizationId, clientId } },
    })
  )
}

export function getOIDCAuthenticationPolicy(organizationId: string, applicationId: string) {
  return read((signal, header) =>
    client.GET(
      "/bff/v1/organizations/{organizationId}/oidc-applications/{applicationId}/authentication-policy",
      {
        signal,
        params: { header, path: { organizationId, applicationId } },
      }
    )
  )
}

export function setOIDCAuthenticationPolicy(
  organizationId: string,
  applicationId: string,
  body: Models["ApplicationAuthentication"]
) {
  return write((signal, header) =>
    client.PUT(
      "/bff/v1/organizations/{organizationId}/oidc-applications/{applicationId}/authentication-policy",
      {
        signal,
        body,
        params: { header, path: { organizationId, applicationId } },
      }
    )
  )
}

export function getOIDCAdmission(organizationId: string, applicationId: string) {
  return read((signal, header) =>
    client.GET(
      "/bff/v1/organizations/{organizationId}/oidc-applications/{applicationId}/member-admission",
      {
        signal,
        params: { header, path: { organizationId, applicationId } },
      }
    )
  )
}

export function putOIDCAdmission(
  organizationId: string,
  applicationId: string,
  body: Models["AdmissionChange"]
) {
  return write((signal, header) =>
    client.PUT(
      "/bff/v1/organizations/{organizationId}/oidc-applications/{applicationId}/member-admission",
      {
        signal,
        body,
        params: { header, path: { organizationId, applicationId } },
      }
    )
  )
}

export function evaluateOIDCAdmission(organizationId: string, applicationId: string, memberId: string) {
  return read((signal, header) =>
    client.GET(
      "/bff/v1/organizations/{organizationId}/oidc-applications/{applicationId}/member-admission/members/{memberId}",
      {
        signal,
        params: { header, path: { organizationId, applicationId, memberId } },
      }
    )
  )
}

export function getGroupVisibility(organizationId: string, clientId: string) {
  return read((signal, header) =>
    client.GET("/bff/v1/organizations/{organizationId}/oidc-applications/{clientId}/group-visibility", {
      signal,
      params: { header, path: { organizationId, clientId } },
    })
  )
}

export function putGroupVisibility(
  organizationId: string,
  clientId: string,
  body: Models["OIDCGroupSelection"]
) {
  return write((signal, header) =>
    client.PUT("/bff/v1/organizations/{organizationId}/oidc-applications/{clientId}/group-visibility", {
      signal,
      body,
      params: { header, path: { organizationId, clientId } },
    })
  )
}
