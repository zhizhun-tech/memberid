import { useEffect, useState } from "react"
import { Alert, AlertDescription } from "@/components/ui/alert"
import { Button } from "@/components/ui/button"
import { Checkbox } from "@/components/ui/checkbox"
import {
  Field,
  FieldGroup,
  FieldLabel,
  FieldLegend,
  FieldSet,
} from "@/components/ui/field"
import type { ProviderDirectory } from "./Providers"

const labels = {
  password: "密码",
  phone: "短信验证码",
  dingtalk: "钉钉",
  feishu: "飞书",
}
type Method = keyof typeof labels
type Policy = {
  methods: Method[]
  publisherMethods: Method[]
  dingTalkProviderIds?: string[]
  feishuProviderIds?: string[]
}
type Props = {
  base: string
  path: string
  owner: boolean
  csrf: string
  request: <T>(path: string, init?: RequestInit) => Promise<T>
}
function toggle<T>(values: T[], value: T) {
  return values.includes(value)
    ? values.filter((item) => item !== value)
    : [...values, value]
}

export function AuthenticationPolicy({
  base,
  path,
  owner,
  csrf,
  request,
}: Props) {
  const [policy, setPolicy] = useState<Policy>()
  const [sources, setSources] = useState<ProviderDirectory["items"]>([])
  const [pending, setPending] = useState(false)
  const [error, setError] = useState("")
  const [saved, setSaved] = useState(false)
  useEffect(() => {
    const controller = new AbortController()
    const options = { signal: controller.signal }
    Promise.all([
      request<Policy>(path, options),
      request<ProviderDirectory>(base + "/providers", options),
    ])
      .then(([data, providers]) => {
        if (!controller.signal.aborted) {
          setPolicy(data)
          setSources(providers.items)
        }
      })
      .catch((err: Error) => {
        if (!controller.signal.aborted) setError(err.message)
      })
    return () => controller.abort()
  }, [base, path, request])

  function change(next: Policy) {
    setSaved(false)
    setError("")
    setPolicy(next)
  }
  async function save() {
    if (pending || !policy) return
    setPending(true)
    setError("")
    setSaved(false)
    try {
      const result = await request<Policy>(path, {
        method: "PUT",
        headers: { "Content-Type": "application/json", "X-CSRF-Token": csrf },
        body: JSON.stringify(policy),
      })
      setPolicy(result)
      setSaved(true)
    } catch (err) {
      setError((err as Error).message)
    } finally {
      setPending(false)
    }
  }
  function methods(key: "methods" | "publisherMethods", title: string) {
    if (!policy) return null
    return (
      <FieldSet disabled={pending}>
        <FieldLegend>{title}</FieldLegend>
        <div className="flex flex-wrap gap-4">
          {(Object.keys(labels) as Method[]).map((method) => {
            const selected = policy[key].includes(method)
            return (
              <Field key={method} orientation="horizontal" className="w-auto">
                <FieldLabel>
                  <Checkbox
                    checked={selected}
                    disabled={pending || (key === "publisherMethods" && !owner)}
                    onCheckedChange={() => {
                      const next = {
                        ...policy,
                        [key]: toggle(policy[key], method),
                      }
                      if (key === "methods" && selected) {
                        if (method === "dingtalk")
                          delete next.dingTalkProviderIds
                        if (method === "feishu") delete next.feishuProviderIds
                      }
                      change(next)
                    }}
                  />
                  {labels[method]}
                </FieldLabel>
              </Field>
            )
          })}
        </div>
      </FieldSet>
    )
  }
  const available =
    policy?.methods.filter((m) => policy.publisherMethods.includes(m)) ?? []
  const invalid =
    !available.length ||
    policy?.dingTalkProviderIds?.length === 0 ||
    policy?.feishuProviderIds?.length === 0
  return (
    <FieldGroup className="mt-6 gap-4">
      {methods("publisherMethods", "发布方允许的登录方式")}
      {methods("methods", "本组织允许的登录方式")}
      {policy &&
        (["dingtalk", "feishu"] as const).map((method) => {
          if (!policy.methods.includes(method)) return null
          const key =
            method === "dingtalk" ? "dingTalkProviderIds" : "feishuProviderIds"
          const ids = policy[key]
          const options = sources.filter((p) => p.type === method)
          return (
            <FieldSet key={method} disabled={pending}>
              <Field orientation="horizontal">
                <FieldLabel>
                  <Checkbox
                    disabled={pending}
                    checked={!!ids}
                    onCheckedChange={(checked) =>
                      change({ ...policy, [key]: checked ? [] : undefined })
                    }
                  />
                  仅允许指定的{labels[method]}身份源
                </FieldLabel>
              </Field>
              {ids && (
                <FieldGroup className="gap-2 pl-6">
                  {options.length === 0 && <span>暂无可用身份源</span>}
                  {[...new Set([...options.map((p) => p.id), ...ids])].map(
                    (id) => {
                      const p = options.find((item) => item.id === id)
                      return (
                        <Field orientation="horizontal" key={id}>
                          <FieldLabel>
                            <Checkbox
                              disabled={pending || (!p && !ids.includes(id))}
                              checked={ids.includes(id)}
                              onCheckedChange={() =>
                                change({ ...policy, [key]: toggle(ids, id) })
                              }
                            />
                            {p
                              ? p.displayName +
                                " · " +
                                p.clientId +
                                (!p.enabled ||
                                p.authorizationStatus !== "active"
                                  ? "（不可用）"
                                  : "")
                              : "已删除的身份源 · " + id}
                          </FieldLabel>
                        </Field>
                      )
                    }
                  )}
                </FieldGroup>
              )}
            </FieldSet>
          )
        })}
      {policy && (
        <>
          <span>
            实际允许的方式 {available.map((m) => labels[m]).join("、") || "无"}
          </span>
          <Button
            type="button"
            className="self-start"
            disabled={pending || invalid}
            onClick={() => void save()}
          >
            保存登录方式
          </Button>
        </>
      )}
      <div className="min-h-6" role="status">
        {error ? (
          <Alert variant="destructive">
            <AlertDescription>{error}</AlertDescription>
          </Alert>
        ) : saved ? (
          "登录方式已保存"
        ) : !policy ? (
          "正在加载登录方式…"
        ) : invalid ? (
          "请选择双方均允许的登录方式和对应身份源。"
        ) : (
          ""
        )}
      </div>
    </FieldGroup>
  )
}
