import { useState } from "react"
import { Button } from "@/components/ui/button"
import { Input } from "@/components/ui/input"
import { Field, FieldLabel } from "@/components/ui/field"

type Props = {
  path: string
  csrf: string
  request: (path: string, init: RequestInit) => Promise<unknown>
}

const levels = { none: "无权限", search: "仅搜索", provision: "搜索和添加成员" }
type Level = keyof typeof levels

export function DirectoryAccess({
  path,
  csrf,
  request,
  providerId,
}: Props & { providerId: string }) {
  const [client, setClient] = useState("")
  const [access, setAccess] = useState<Level>()
  const [busy, setBusy] = useState(false)
  const [message, setMessage] = useState("")
  async function load(change?: Level) {
    setBusy(true)
    setMessage("")
    try {
      const result = (await request(
        path +
          "/application-identities/" +
          encodeURIComponent(client.trim()) +
          "/directory-access/" +
          encodeURIComponent(providerId),
        change
          ? {
              method: "PUT",
              headers: {
                "Content-Type": "application/json",
                "X-CSRF-Token": csrf,
              },
              body: JSON.stringify({ access: change }),
            }
          : { method: "GET" }
      )) as { access: Level }
      setAccess(result.access)
      if (change) setMessage("已更新直接授权")
    } catch (e) {
      setMessage((e as Error).message)
    } finally {
      setBusy(false)
    }
  }
  return (
    <details>
      <summary className="cursor-pointer text-sm font-medium">
        应用通讯录授权
      </summary>
      <form
        className="mt-3 space-y-2"
        onSubmit={(e) => {
          e.preventDefault()
          void load()
        }}
      >
        <Field>
          <FieldLabel htmlFor="directory-client">应用 Client ID</FieldLabel>
          <div className="flex gap-2">
            <Input
              id="directory-client"
              value={client}
              readOnly={busy}
              onChange={(e) => {
                setClient(e.target.value)
                setAccess(undefined)
                setMessage("")
              }}
            />
            <Button
              disabled={busy || !client.trim()}
              type="submit"
              variant="outline"
            >
              查询
            </Button>
          </div>
        </Field>
        {access && (
          <>
            <p className="text-sm">
              当前直接授权为{levels[access]}。管理员角色仍可独立访问此通讯录。
            </p>
            <div className="flex flex-wrap gap-2">
              {(Object.keys(levels) as Level[]).map((k) => (
                <Button
                  key={k}
                  type="button"
                  size="sm"
                  variant={access === k ? "default" : "outline"}
                  disabled={busy || k === access}
                  onClick={() => void load(k)}
                >
                  {levels[k]}
                </Button>
              ))}
            </div>
          </>
        )}
        <p role="status" className="min-h-5 text-sm">
          {message}
        </p>
      </form>
    </details>
  )
}

const stepNames = {
  credentials: "应用凭证",
  search: "员工搜索",
  detail: "员工详情",
  identityStatus: "身份和在职状态",
}
const statuses = {
  verified: "已验证",
  denied: "已拒绝",
  inconclusive: "无法确定",
  unchecked: "未检查",
}
const fixes = {
  credentials: "请核对应用凭证",
  search: "请开通 directory:employee:search 并发布应用",
  detail: "请核对 directory:employee:read 和应用通讯录范围",
  identityStatus: "请检查 directory:employee.base.status:read 及员工字段权限",
}
type Report = Record<keyof typeof stepNames, keyof typeof statuses> & {
  checkedAt: string
  sample?: string
}

export function FeishuDirectoryCheck({ path, csrf, request }: Props) {
  const [query, setQuery] = useState("")
  const [report, setReport] = useState<Report>()
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState("")
  async function check() {
    setBusy(true)
    setReport(undefined)
    setError("")
    try {
      setReport(
        (await request(path, {
          method: "POST",
          headers: { "Content-Type": "application/json", "X-CSRF-Token": csrf },
          body: JSON.stringify({ query: query.trim() }),
        })) as Report
      )
    } catch (e) {
      setError((e as Error).message)
    } finally {
      setBusy(false)
    }
  }
  return (
    <form
      className="space-y-2 text-sm"
      onSubmit={(e) => {
        e.preventDefault()
        void check()
      }}
    >
      <Field>
        <FieldLabel htmlFor="directory-query">员工姓名或员工标识</FieldLabel>
        <div className="flex gap-2">
          <Input
            id="directory-query"
            maxLength={128}
            value={query}
            readOnly={busy}
            onChange={(e) => {
              setQuery(e.target.value)
              setReport(undefined)
              setError("")
            }}
          />
          <Button
            type="submit"
            disabled={busy || !query.trim()}
            variant="outline"
          >
            检查通讯录
          </Button>
        </div>
      </Field>
      <div role="status" className="min-h-5">
        {busy ? "检查中…" : error}
        {report && (
          <>
            <p>{new Date(report.checkedAt).toLocaleString()}</p>
            {(Object.keys(stepNames) as (keyof typeof stepNames)[]).map((k) => (
              <div key={k} className="flex justify-between gap-2">
                <span>{stepNames[k]}</span>
                <span>
                  {statuses[report[k]]}
                  {report[k] === "denied" && " · " + fixes[k]}
                </span>
              </div>
            ))}
            {report.sample === "empty"
              ? "没有可核验的匹配员工"
              : report.sample === "ambiguous"
                ? "匹配多名员工，请缩小查询范围"
                : report.identityStatus === "verified"
                  ? "本次检查仅覆盖一名员工"
                  : ""}
          </>
        )}
      </div>
    </form>
  )
}
