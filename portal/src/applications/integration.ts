import type { Models } from "./transport.ts"

export function integrationInfo(
  { issuer, serviceDocumentation }: Pick<Models["APIResourceList"], "issuer" | "serviceDocumentation">,
  resource: Pick<Models["APIResource"], "id" | "defaultUri" | "customUris" | "scopes">
) {
  const permissions = resource.scopes.map(({ name }) => name)
  return JSON.stringify({
    issuer,
    discovery: issuer + "/.well-known/openid-configuration",
    audience: resource.id,
    permissions,
    clientRequests: [resource.defaultUri, ...resource.customUris].map((resource) => ({
      resource,
      scopes: permissions.map((name) => resource + "/" + name),
    })),
    apiEndpoint: "请向 API 提供方获取实际服务地址，不能从资源标识推断。",
    guide: serviceDocumentation ?? "请索取当前安装包随附的 API 接入指南。",
  }, null, 2)
}
