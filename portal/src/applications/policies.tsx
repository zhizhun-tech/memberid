import { useProviders, SourceChoices } from "./providers.tsx"
import { Alert, Button, Checkbox, Radio, Tabs } from "antd"
import { useState } from "react"
import { Access } from "../member-diagnostics.tsx"
import type { Change, Models, Query } from "./transport.ts"
import { type Scope, useQuery, useReview } from "./tasks.tsx"
import { ChooseMember, type Entry, Groups, Selection } from "./selection.tsx"

type Rule = Models["AdmissionPolicy"]
type Auth = Models["ApplicationAuthentication"]
type Method = Auth["methods"][number]

type Policy = Scope & {
  id: string
  owner: boolean
  getAuth: Query<Auth>
  putAuth: (value: Auth) => Change<Auth>
  getAdmission: Query<Rule>
  putAdmission: (value: Models["AdmissionChange"]) => Change<Rule>
  evaluate: (member: string) => Query<Models["AdmissionMatch"]>
  reload: () => void
}

export function Policies(props: Policy & { admission: boolean }) {
  return (
    <Tabs
      destroyOnHidden
      items={[
        { key: "auth", label: "认证方式", children: <Authentication {...props} /> },
        ...(props.admission
          ? [
              { key: "members", label: "成员范围", children: <Admission {...props} /> },
              { key: "check", label: "核对成员", children: <Check {...props} /> },
            ]
          : []),
      ]}
    />
  )
}

const names = { password: "密码", phone: "短信验证码", dingtalk: "钉钉", feishu: "飞书" }
const labels = (methods: Method[]) => methods.map((m) => names[m]).join("、")
const sources = [
  ["dingtalk", "dingTalkProviderIds"],
  ["feishu", "feishuProviderIds"],
] as const
function Authentication(props: Policy) {
  const auth = useQuery(props.workspace, props.id, props.getAuth)
  return auth.status ?? (auth.data && <AuthEditor {...props} current={auth.data} reload={auth.reload} />)
}

function AuthEditor({
  workspace,
  organizationId,
  owner,
  current,
  getAuth,
  putAuth,
  reload,
}: Policy & { current: Auth }) {
  const providers = useProviders({ workspace, organizationId })
  const [methods, change] = useState(current.methods)
  const [published, publish] = useState(current.publisherMethods)
  const [ids, set] = useState({
    dingTalkProviderIds: current.dingTalkProviderIds ?? [],
    feishuProviderIds: current.feishuProviderIds ?? [],
  })
  const { review, feedback } = useReview(workspace)
  const next: Auth = { methods, publisherMethods: published }
  for (const [method, key] of sources) {
    if (methods.includes(method) && ids[key].length) next[key] = ids[key]
  }
  const valid = methods.length && published.length
  function choices(title: string, values: Method[], update: (v: Method[]) => void) {
    return (
      <fieldset>
        <legend>{title}</legend>
        <div className="app-actions">
          {(Object.keys(names) as Method[]).map((key) => (
            <Checkbox
              key={key}
              checked={values.includes(key)}
              onChange={(e) =>
                update(e.target.checked ? [...values, key] : values.filter((v) => v !== key))
              }
            >
              {names[key]}
            </Checkbox>
          ))}
        </div>
      </fieldset>
    )
  }
  return (
    <div className="app-fields">
      {owner ? (
        choices("发布方允许的方式", published, publish)
      ) : (
        <span>发布方允许 · {labels(published)}</span>
      )}
      {choices("本组织允许的方式", methods, change)}
      {providers.status}
      {sources.map(
        ([method, key]) =>
          methods.includes(method) && (
            <SourceChoices
              key={key}
              items={providers.data?.items ?? []}
              kind={method}
              label={names[method]}
              value={ids[key]}
              update={(v) => set({ ...ids, [key]: v })}
            />
          )
      )}
      {!methods.some((m) => published.includes(m)) && (
        <Alert type="warning" title="双方没有共同的认证方式，成员将无法登录" />
      )}
      <div>
        <Button
          disabled={!valid}
          onClick={() =>
            review(
              "更改认证方式",
              <div className="app-preview">
                <span>发布方 · {labels(published)}</span>
                <span>本组织 · {labels(methods)}</span>
                {sources.map(
                  ([method, key]) =>
                    methods.includes(method) && (
                      <span key={key}>
                        {names[method]} ·{" "}
                        {next[key]
                          ?.map(
                            (id) =>
                              (providers.data?.items.find((i) => i.id === id)?.displayName ?? "身份源") +
                              " · " +
                              id
                          )
                          .join("、") ?? "全部身份源"}
                      </span>
                    )
                )}
                <span className="app-danger">
                  {sources.some(
                    ([method, key]) => methods.includes(method) && current[key]?.length && !next[key]
                  ) && "清空身份源列表会允许该方式的全部身份源。"}
                  移除认证方式可能使已有授权失效。{owner && "发布方限制对所有接入组织生效。"}
                </span>
              </div>,
              putAuth(next),
              getAuth,
              (after) => JSON.stringify(after) === JSON.stringify(current),
              reload
            )
          }
        >
          核对认证方式
        </Button>
      </div>
      {feedback}
    </div>
  )
}

function Admission(props: Policy) {
  const rule = useQuery(props.workspace, props.id, props.getAdmission)
  return rule.status ?? (rule.data && <Members {...props} current={rule.data} />)
}

function Members(props: Policy & { current: Rule }) {
  const { current, workspace, getAdmission, putAdmission, reload } = props
  const [mode, setMode] = useState(current.mode)
  const [members, select] = useState(current.members)
  const [groups, change] = useState(current.groups)
  const { review, feedback } = useReview(workspace)
  const all = mode === "all"
  const empty = !all && !members.length && !groups.length
  const { revision, activationId } = current
  return (
    <div className="app-fields">
      <Radio.Group
        value={mode}
        onChange={(e) => setMode(e.target.value)}
        options={[
          { label: "所有符合条件的成员", value: "all" },
          { label: "指定成员和组", value: "selected" },
        ]}
      />
      {!all && (
        <>
          <fieldset>
            <legend>直接允许的成员</legend>
            <Selection items={members} remove={(key) => select(members.filter((row) => row.id !== key))} />
            <div>
              <ChooseMember {...props} selected={members} choose={(entry) => select([...members, entry])} />
            </div>
          </fieldset>
          <Groups {...props} value={groups} change={change} />
        </>
      )}
      {empty && <Alert type="warning" title="所选范围为空，将阻止所有成员登录" />}
      <div>
        <Button
          onClick={() =>
            review(
              "更改登录范围",
              <div className="app-preview">
                {all ? (
                  "所有符合条件的成员"
                ) : empty ? (
                  "不允许任何成员登录"
                ) : (
                  <>
                    <strong>直接允许的成员</strong>
                    <Selection items={members} />
                    <strong>允许的成员组</strong>
                    <Selection items={groups} />
                  </>
                )}
                <span className="app-danger">
                  {all ? "现有名单将被清除。" : "失去最后一条允许路径的成员将无法登录或续期。"}
                </span>
              </div>,
              putAdmission({
                mode,
                activationId,
                revision,
                memberIds: all ? [] : members.map((m) => m.id),
                groupIds: all ? [] : groups.map((g) => g.id),
              }),
              getAdmission,
              (rule) => rule.activationId === activationId && rule.revision === revision,
              reload
            )
          }
        >
          核对成员范围
        </Button>
      </div>
      {feedback}
    </div>
  )
}

function Check(props: Policy) {
  const [member, choose] = useState<Entry>()
  return (
    <div className="app-fields">
      <div>
        <ChooseMember {...props} choose={choose} />
      </div>
      {member && (
        <>
          <Selection items={[member]} />
          <Access
            key={member.id}
            workspace={props.workspace}
            organizationId={props.organizationId}
            memberId={member.id}
            applicationId={props.id}
          />
          <Match {...props} member={member.id} />
        </>
      )}
    </div>
  )
}
function Match({ workspace, member, evaluate }: Policy & { member: string }) {
  const { data, status, reload } = useQuery(workspace, member, evaluate(member))
  return (
    status ??
    (data && (
      <div className="app-fields">
        <strong>
          成员范围 ·{" "}
          {data.mode === "all"
            ? "允许全部"
            : data.direct
              ? "直接匹配"
              : data.groups.length
                ? "通过成员组匹配"
                : "未匹配"}
        </strong>
        <Selection items={data.groups} />
        <div>
          <Button onClick={reload}>重新查询</Button>
        </div>
      </div>
    ))
  )
}
