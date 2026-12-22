import { Alert, Button, Flex, Input, Select, Typography } from "antd"
import { client, headers, organization, useRead, type Scope } from "../people.tsx"
import type { Models } from "./transport.ts"

type Mapping = Models["SAMLMapping"]
type Operation = Mapping["operation"]
type Names = Record<string, string>
export type OutputRow = { key: string; name: string; existing?: boolean }

const operations: Record<Operation, string> = {
  copy: "直接使用",
  upper: "转大写",
  lower: "转小写",
  join: "拼接",
  constant: "固定值",
  emailPrefix: "邮箱前缀",
}
const sources: Names = {
  employeeId: "工号",
  department: "部门",
  jobTitle: "职位",
  employeeHireDate: "入职时间",
  DisplayName: "显示名称",
  Email: "管理邮箱",
  OrganizationID: "组织 ID",
  Username: "应用用户名",
}
const format = (name: string) => (name.includes(":") ? "URI" : "Basic")

export function SharedOutputs({
  rows,
  change,
}: {
  rows: OutputRow[]
  change: (rows: OutputRow[]) => void
}) {
  function update(index: number, patch: Partial<OutputRow>) {
    change(rows.map((row, i) => (i === index ? { ...row, ...patch } : row)))
  }
  return (
    <fieldset>
      <legend>额外输出属性</legend>
      <Flex vertical gap="small">
        {rows.map((row, i) => (
          <Flex align="center" gap="small" key={i}>
            <Input
              aria-label="属性标识"
              placeholder="属性标识"
              maxLength={64}
              disabled={row.existing}
              value={row.key}
              onChange={(e) => update(i, { key: e.target.value })}
            />
            <Input
              aria-label="输出名称"
              placeholder="输出名称或 URI"
              value={row.name}
              onChange={(e) => update(i, { name: e.target.value })}
            />
            <Typography.Text>{format(row.name)}</Typography.Text>
            <Button danger onClick={() => change(rows.filter((_, index) => index !== i))}>
              移除
            </Button>
          </Flex>
        ))}
        <Button onClick={() => change([...rows, { key: "", name: "" }])}>添加输出属性</Button>
      </Flex>
    </fieldset>
  )
}

export function completeMappings(rules: Mapping[]) {
  return rules.every((rule) =>
    rule.operation === "constant"
      ? !!rule.argument?.trim()
      : !!rule.source && (rule.operation !== "join" || !!rule.second)
  )
}

export function MappingSummary({
  rules,
  names,
  labels,
}: {
  rules: Mapping[]
  names: Names
  labels: Names
}) {
  function source(key?: string) {
    return key ? (sources[key] ?? labels[key] ?? key) : ""
  }
  return (
    <>
      {rules.map((m) => (
        <span key={m.output}>
          {operations[m.operation]} · {m.operation === "constant" ? m.argument : source(m.source)}
          {m.operation === "join" && (
            <>
              {" "}
              + “{m.argument ?? ""}” + {source(m.second)}
            </>
          )}
          {" → "}
          <code>{names[m.output]}</code>（{format(names[m.output])}）
        </span>
      ))}
    </>
  )
}

export function useMappingFields({ organizationId, workspace }: Scope, names: Names) {
  const enabled = Object.keys(names).length > 0
  const { data, status } = useRead<Models["MemberFieldList"]>(
    workspace,
    organizationId + enabled,
    (signal) =>
      enabled
        ? client.GET(`${organization}/member-fields`, {
            params: { path: { organizationId }, header: headers(workspace) },
            signal,
          })
        : Promise.resolve({ data: { items: [] } })
  )
  const custom = Object.fromEntries(
    (data?.items ?? []).map((f) => [f.id, f.label + "（" + f.key + "）"])
  )
  return { custom, status }
}

export function LocalMappings({
  names,
  attributes,
  rules,
  change,
  custom,
}: {
  names: Names
  attributes: string[]
  rules: Mapping[]
  change: (rules: Mapping[]) => void
  custom: Names
}) {
  const choices = Object.entries({ ...sources, ...custom }).map(([value, label]) => ({
    value,
    label,
  }))
  const blocked = (key?: string) =>
    !!key && ["Email", "DisplayName", "OrganizationID"].includes(key) && !attributes.includes(key)
  function replace(output: string, rule?: Mapping) {
    const next = rules.filter((m) => m.output !== output)
    change(rule ? [...next, rule] : next)
  }
  return (
    <fieldset>
      <legend>本组织的额外属性映射</legend>
      <Flex vertical gap="middle">
        {Object.entries(names).map(([output, name]) => {
          const rule = rules.find((m) => m.output === output)
          function operation(op: Operation | "off") {
            if (op === "off") return replace(output)
            if (op === "constant") return replace(output, { output, operation: op })
            replace(output, {
              output,
              operation: op,
              source: op === "emailPrefix" ? "Email" : rule?.source,
            })
          }
          function pick(key: "source" | "second") {
            if (!rule) return null
            const label = key === "source" ? "来源" : "第二个来源"
            return (
              <Select
                aria-label={name + label}
                placeholder={label}
                options={choices}
                showSearch={{ optionFilterProp: "label" }}
                value={rule[key]}
                onChange={(value) => replace(output, { ...rule, [key]: value })}
              />
            )
          }
          return (
            <Flex vertical gap="small" key={output}>
              <Typography.Text strong>
                {name}（{format(name)}）
              </Typography.Text>
              <Select<Operation | "off">
                aria-label={name + "转换"}
                value={rule?.operation ?? "off"}
                onChange={operation}
                options={[
                  { value: "off", label: "不提供" },
                  ...Object.entries(operations).map(([value, label]) => ({ value, label })),
                ]}
              />
              {rule && (
                <>
                  {rule.operation !== "constant" &&
                    rule.operation !== "emailPrefix" &&
                    pick("source")}
                  {(rule.operation === "constant" || rule.operation === "join") && (
                    <Input
                      aria-label={name + (rule.operation === "join" ? "分隔符" : "固定值")}
                      placeholder={rule.operation === "join" ? "分隔符" : "固定值"}
                      value={rule.argument ?? ""}
                      onChange={(e) =>
                        replace(output, { ...rule, argument: e.target.value || undefined })
                      }
                    />
                  )}
                  {rule.operation === "join" && pick("second")}
                  {(blocked(rule.source) || blocked(rule.second)) && (
                    <Alert type="warning" title="来源未开启披露，此属性不会发送" />
                  )}
                </>
              )}
            </Flex>
          )
        })}
      </Flex>
    </fieldset>
  )
}
