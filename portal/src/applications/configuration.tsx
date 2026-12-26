import { Alert, Button, Flex, Modal, Tag } from "antd"
import { useState } from "react"
import { linkTo } from "../navigation.ts"
import { useCursor } from "../people.tsx"
import { checkApplication } from "./api.ts"
import { approvalStatus } from "./decisions.ts"
import { Identifier, type Scope, useQuery } from "./tasks.tsx"

const messages: Record<string, string> = {
  organizationDisabled: "请平台管理员检查组织停用状态",
  applicationDisabled: "请发布方检查应用停用状态",
  organizationPolicy: "本组织的登录策略已阻止此应用",
  missingRegistration: "请发布方补全应用注册信息",
  emptyAdmission: "本组织选择的成员范围内没有成员",
  missingMapping: "请本组织管理员设置用户名映射",
  noMethod: "没有可用的认证方式，请核对发布方限制、本组织的认证方式和身份源",
}
const methods: Record<string, string> = { password: "密码", phone: "短信验证码", dingtalk: "钉钉", feishu: "飞书" }
const evidence: Record<string, string> = {
  memberEligibility: "成员资格和绑定",
  liveIntegration: "应用端联调",
  apiApprovals: "API 批准状态（组织或登录策略已阻止访问）",
  smsDelivery: "短信送达",
  dingtalk: "钉钉在线登录",
  feishu: "飞书在线登录",
}
type Props = Scope & { id: string }

export function Configuration({ workspace, organizationId, id }: Props) {
  const [open, show] = useState(false)
  return (
    <>
      <Button onClick={() => show(true)}>检查登录配置</Button>
      <Modal title="登录配置检查" open={open} onCancel={() => show(false)} footer={null}>
        {open && <Report key={organizationId + id} workspace={workspace} organizationId={organizationId} id={id} />}
      </Modal>
    </>
  )
}

function Report({ workspace, organizationId, id }: Props) {
  const cursor = useCursor()
  const { data, status, reload } = useQuery(workspace, organizationId + id + (cursor.after ?? ""),
    checkApplication(organizationId, id, cursor.after))
  if (!data) return status
  const { application, organization, permissions } = data
  const saml = application.protocol === "saml"
  return (
    <Flex vertical gap="small">
      <Flex wrap gap="small" align="center">
        <Tag>{saml ? "SAML" : "OIDC"}</Tag><Tag>{data.owner ? "本组织发布" : "外部接入"}</Tag>
        {new Date(data.checkedAt).toLocaleString()}
        <Button onClick={() => cursor.after ? cursor.reset() : reload()}>重新检查</Button>
      </Flex>
      <Identifier name={application.displayName} id={application.id} />
      <Identifier name={organization.displayName} id={organization.id} />
      {data.blockers.length
        ? data.blockers.map((reason) => <Alert key={reason} type="warning" title={messages[reason] ?? reason} />)
        : <Tag color="success">本地配置未发现登录阻碍</Tag>}
      <span>{data.enabled ? "应用已启用" : "应用已停用"} · {data.allowed ? "本组织允许登录" : "本组织阻止登录"}</span>
      <span>成员范围 · {{ all: "全部成员", selected: "指定成员或群组", empty: "无人符合" }[data.admission]}</span>
      <span>认证方式 · {data.methods.map((m) => methods[m] ?? m).join("、") || "无"}</span>
      {!data.blockers.includes("missingRegistration") && (
        <span>{saml ? "已登记实体 ID 和断言接收地址" : "已登记登录回调地址"}</span>
      )}
      {data.username && <span>用户名 · {{ required: "已配置映射，需核对成员用户名", missing: "缺少映射", optional: "可选" }[data.username]}</span>}
      <span>仍需验证 · {data.uncertain.map((u) => evidence[u] ?? u).join("、")}</span>
      {permissions && <>
        <strong>API 权限（与登录分开检查）</strong>
        {!permissions.items.length && !cursor.after && <span>无可见声明或批准，单独登录无需 API 权限</span>}
        {permissions.items.map((item) => (
          <Flex vertical key={item.resourceId}>
            <Identifier name={item.displayName} id={item.resourceId} />
            <span>{item.clientRestricted ? "API 指定权限清单" : "API 默认规则"}{!item.enabled && " · API 不可用"}</span>
            {item.scopes.map((s) => <span key={s.name}>
              {s.name} · {item.declared.includes(s.name) ? "已声明" : "未声明"} · {approvalStatus(s, item, data.consentPolicy)}
            </span>)}
          </Flex>
        ))}
        {cursor.controls(permissions.nextAfter)}
      </>}
      <Flex gap="small" wrap>
        <a href={linkTo("uses", organizationId)}>使用的应用</a>
        <a href={linkTo("providers", organizationId)}>身份源管理</a>
        {permissions && <a href={linkTo("approvals", organizationId)}>API 授权</a>}
        <a href={linkTo("members", organizationId)}>选择成员进行登录诊断</a>
      </Flex>
    </Flex>
  )
}
