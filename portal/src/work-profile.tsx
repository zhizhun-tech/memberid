import { Button, Descriptions, Form, Input, Typography } from "antd"
import { useState } from "react"
import { client, headers, member, useRead, useReview, type People, type Scope } from "./people.tsx"
import type { MemberPath } from "./bff.ts"

type Props = Scope & MemberPath & { displayName: string }
type Work = People["MemberWorkProfile"]
const endpoint = `${member}/work-profile` as const
const fields = ["employeeId", "department", "jobTitle", "employeeHireDate"] as const
const labels = {
  employeeId: "工号",
  department: "主部门",
  jobTitle: "职位",
  employeeHireDate: "入职时间（本地时间）",
}

const outcomes = { synced: "已同步", pending: "待同步", unavailable: "未取得数据", invalid: "格式无效" }

function localTime(value: string) {
  if (!value) return ""
  const time = new Date(value)
  return new Date(time.getTime() - time.getTimezoneOffset() * 60000).toISOString().slice(0, 19)
}

export function WorkProfile(props: Props) {
  const { workspace, organizationId, memberId } = props
  const path = { organizationId, memberId }
  const { data, reload, status } = useRead(workspace, memberId, (signal) =>
    client.GET(endpoint, { params: { path, header: headers(workspace) }, signal })
  )
  const { review, feedback } = useReview(workspace)
  return (
    <section>
      <Typography.Title level={5}>工作资料</Typography.Title>
      {status}
      {data && (
        <WorkFields
          key={memberId + data.revision}
          work={data}
          save={(next) =>
            review({
              title: "保存工作资料",
              details: (
                <Descriptions
                  title={props.displayName}
                  column={1}
                  items={fields.filter((f) => data[f] !== next[f]).map((f) => ({
                    key: f,
                    label: labels[f],
                    children: [data[f], next[f]]
                      .map((v) => (f === "employeeHireDate" && v ? new Date(v).toLocaleString("zh-CN") : v || "未设置"))
                      .join(" → "),
                  }))}
                />
              ),
              check: async (signal) =>
                (await client.GET(endpoint, { params: { path, header: headers(workspace) }, signal }))
                  .data?.revision === data.revision,
              send: (signal, c) =>
                client.PUT(endpoint, {
                  params: { path, header: headers(workspace, c) },
                  body: next,
                  signal,
                }),
              done: reload,
              failed: reload,
            })
          }
        />
      )}
      {feedback}
    </section>
  )
}

function WorkFields({ work, save }: { work: Work; save: (work: Work) => void }) {
  const start = localTime(work.employeeHireDate)
  const [values, edit] = useState({ ...work, employeeHireDate: start })
  function submit() {
    const hire = values.employeeHireDate
    save({
      revision: work.revision,
      employeeId: values.employeeId.trim(),
      department: values.department.trim(),
      jobTitle: values.jobTitle.trim(),
      employeeHireDate: hire === start ? work.employeeHireDate : hire ? new Date(hire).toISOString() : "",
    })
  }
  return (
    <Form layout="vertical" onFinish={submit}>
      <div className="people-columns">
        {fields.map((key) => (
          <Form.Item key={key} label={work.sync?.[key] ? labels[key] + " · " + outcomes[work.sync[key].status] : labels[key]} htmlFor={"work-" + key}>
            <Input
              id={"work-" + key}
              type={key === "employeeHireDate" ? "datetime-local" : "text"}
              step={key === "employeeHireDate" ? 1 : undefined}
              maxLength={256}
              value={values[key]}
              disabled={!!work.sync?.[key]}
              allowClear={!work.sync?.[key]}
              onChange={(e) => edit({ ...values, [key]: e.target.value })}
            />
          </Form.Item>
        ))}
      </div>
      <Button
        htmlType="submit"
        disabled={fields.every((f) =>
          f === "employeeHireDate" ? values[f] === start : values[f].trim() === work[f]
        )}
      >
        保存工作资料
      </Button>
    </Form>
  )
}
