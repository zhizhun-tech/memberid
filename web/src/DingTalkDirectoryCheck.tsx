import { useState, type FormEvent } from "react"
import { RecordTime, RequestReference } from "@/components/directory"
import { Alert, AlertDescription } from "@/components/ui/alert"
import { Button } from "@/components/ui/button"
import { Field, FieldLabel } from "@/components/ui/field"
import { Input } from "@/components/ui/input"

const statuses = {
  verified: "已验证",
  denied: "已拒绝",
  unchecked: "未检查",
  inconclusive: "无法确定",
}

type Observation = {
  status: keyof typeof statuses
  checkedAt?: string
}
type Report = {
  revision: number
  requestReference?: string
  applicationToken: Observation
  employeeSearch: Observation
  employeeDetail: Observation
  match?: "none" | "single" | "multiple"
}

export function DingTalkDirectoryCheck({
  path,
  csrf,
  request,
}: {
  path: string
  csrf: string
  request: (path: string, init: RequestInit) => Promise<unknown>
}) {
  const [query, setQuery] = useState("")
  const [pending, setPending] = useState(false)
  const [report, setReport] = useState<Report>()
  const [error, setError] = useState("")
  async function check(event: FormEvent) {
    event.preventDefault()
    if (!query.trim() || pending) return
    setPending(true)
    setError("")
    setReport(undefined)
    try {
      setReport(
        (await request(path, {
          method: "POST",
          headers: { "X-CSRF-Token": csrf, "Content-Type": "application/json" },
          body: JSON.stringify({ query: query.trim() }),
        })) as Report
      )
    } catch (cause) {
      setError((cause as Error).message)
    } finally {
      setPending(false)
    }
  }
  return (
    <form onSubmit={check} className="flex flex-col gap-2">
      <Field>
        <FieldLabel htmlFor="dt-check-name">用于检查的员工姓名</FieldLabel>
        <div className="flex items-center gap-2">
          <Input
            id="dt-check-name"
            autoComplete="off"
            readOnly={pending}
            value={query}
            onChange={(event) => {
              setQuery(event.target.value)
              setReport(undefined)
              setError("")
            }}
          />
          <Button
            type="submit"
            variant="outline"
            disabled={pending || !query.trim()}
          >
            {pending ? "正在检查…" : "检查通讯录"}
          </Button>
        </div>
      </Field>
      <div className="form-feedback" role="status">
        {error && (
          <Alert variant="destructive">
            <AlertDescription>{error}</AlertDescription>
          </Alert>
        )}
        {report && (
          <Alert>
            <AlertDescription>
              <span>本次检查范围（配置版本 {report.revision}）</span>
              <dl>
                {(
                  [
                    "applicationToken",
                    "employeeSearch",
                    "employeeDetail",
                  ] as const
                ).map((key) => {
                  const observation = report[key]
                  const label = {
                    applicationToken: "应用授权（当前身份源）",
                    employeeSearch: "员工搜索（本次查询）",
                    employeeDetail:
                      report.match === "single"
                        ? "员工详情（仅限唯一匹配员工）"
                        : "员工详情",
                  }[key]
                  return (
                    <div key={key}>
                      <dt>{label}</dt>
                      <dd>
                        {statuses[observation.status]}{" "}
                        {observation.checkedAt && (
                          <RecordTime value={observation.checkedAt} />
                        )}
                      </dd>
                    </div>
                  )
                })}
              </dl>
              {report.match === "none" && (
                <span>未找到可见员工，无法验证详情权限。</span>
              )}
              {report.match === "multiple" && (
                <span>匹配到多名员工，请缩小查询范围。</span>
              )}
              {report.applicationToken.status === "denied" && (
                <span>当前身份源的应用授权已撤销。</span>
              )}
              {report.requestReference && (
                <RequestReference value={report.requestReference} />
              )}
            </AlertDescription>
          </Alert>
        )}
      </div>
    </form>
  )
}
