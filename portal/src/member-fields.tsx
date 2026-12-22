import { Alert, Button, Drawer, Flex, Form, Input, Space, Table, Typography } from "antd"
import { useState } from "react"
import {
  client,
  headers,
  member,
  organization,
  useRead,
  useReview,
  type People,
  type Scope,
} from "./people.tsx"
import type { MemberPath } from "./bff.ts"

const definitions = `${organization}/member-fields` as const
const values = `${member}/custom-fields` as const
type Field = People["MemberField"]
type Value = People["MemberFieldValue"]

export function MemberFields(props: Scope) {
  const [open, show] = useState(false)
  return (
    <>
      <Button onClick={() => show(true)}>自定义字段</Button>
      <Drawer
        title="自定义字段"
        size="large"
        open={open}
        onClose={() => show(false)}
        destroyOnHidden
      >
        {open && <FieldList key={props.organizationId} {...props} />}
      </Drawer>
    </>
  )
}

function FieldList({ workspace, organizationId }: Scope) {
  const path = { organizationId }
  const read = (signal: AbortSignal) =>
    client.GET(definitions, { params: { path, header: headers(workspace) }, signal })
  const { data, status, reload } = useRead(workspace, organizationId, read)
  const { review, feedback } = useReview(workspace)
  const [form] = Form.useForm<People["CreateFieldInput"]>()
  function create(input: People["CreateFieldInput"]) {
    const body = { key: input.key, label: input.label.trim() }
    review({
      title: "新建自定义字段",
      details: (
        <>
          {body.label}（{body.key}）
        </>
      ),
      check: async (signal) =>
        (await read(signal)).data?.items.every((f) => f.key !== body.key) === true,
      send: (signal, c) =>
        client.POST(definitions, { params: { path, header: headers(workspace, c) }, body, signal }),
      done: () => {
        form.resetFields()
        reload()
      },
      failed: reload,
    })
  }
  function rename(field: Field, label: string) {
    const { id, revision } = field
    review({
      title: "修改字段显示名",
      details: (
        <>
          {field.key} · {field.label} → {label}
        </>
      ),
      check: async (signal) =>
        (await read(signal)).data?.items.some((f) => f.id === id && f.revision === revision) ===
        true,
      send: (signal, c) =>
        client.PUT(definitions, {
          params: { path, header: headers(workspace, c) },
          body: { id, revision, label },
          signal,
        }),
      done: reload,
      failed: reload,
    })
  }
  function remove(field: Field) {
    review({
      title: "永久删除自定义字段",
      details: (
        <Alert
          type="warning"
          showIcon
          title={field.label + "（" + field.key + "）"}
          description={
            <>
              <p>
                将永久清除本组织 {field.valueCount} 位成员的字段值。重新创建同名字段也无法恢复。
              </p>
              {field.mappings?.length ? (
                <>
                  <strong>同时移除以下应用映射</strong>
                  <ul>
                    {field.mappings.map((m) => (
                      <li key={m.applicationId + m.output}>
                        {m.displayName}（{m.applicationId}） · {m.output} → {m.name}（{m.operation}
                        ）
                      </li>
                    ))}
                  </ul>
                </>
              ) : null}
            </>
          }
        />
      ),
      check: async (signal) =>
        (await read(signal)).data?.items.some(
          (f) => f.id === field.id && f.review === field.review
        ) === true,
      send: (signal, c) =>
        client.POST(`${definitions}/delete`, {
          params: { path, header: headers(workspace, c) },
          body: { id: field.id, review: field.review },
          signal,
        }),
      done: reload,
      failed: reload,
    })
  }
  return (
    <Flex vertical gap="middle">
      <Form form={form} onFinish={create} layout="vertical">
        <Form.Item
          label="字段名"
          name="key"
          rules={[
            {
              required: true,
              pattern: /^[a-zA-Z][a-zA-Z0-9_]{0,63}$/,
              message: "请用字母开头，限字母、数字和下划线",
            },
          ]}
        >
          <Input maxLength={64} placeholder="staff_code" />
        </Form.Item>
        <Form.Item
          label="显示名"
          name="label"
          rules={[{ required: true, whitespace: true, message: "请输入显示名" }]}
        >
          <Input maxLength={128} />
        </Form.Item>
        <Button type="primary" htmlType="submit">
          新建字段
        </Button>
      </Form>
      {feedback}
      {status}
      {data && (
        <Table<Field>
          rowKey="id"
          dataSource={data.items}
          size="small"
          pagination={false}
          columns={[
            { title: "字段名", dataIndex: "key" },
            {
              title: "显示名",
              render: (_, f) => (
                <TextEdit
                  key={f.id + f.revision}
                  label={f.key}
                  initial={f.label}
                  save={(label) => rename(f, label)}
                />
              ),
            },
            { title: "已填写", dataIndex: "valueCount" },
            {
              title: "操作",
              render: (_, f) => (
                <Button type="link" danger onClick={() => remove(f)}>
                  删除
                </Button>
              ),
            },
          ]}
        />
      )}
    </Flex>
  )
}

function TextEdit({
  label,
  initial,
  save,
  allowEmpty = false,
}: {
  label: string
  initial: string
  save: (value: string) => void
  allowEmpty?: boolean
}) {
  const [value, setValue] = useState(initial)
  const next = value.trim()
  return (
    <Space.Compact block>
      <Input
        aria-label={label}
        maxLength={allowEmpty ? 1024 : 128}
        value={value}
        allowClear
        onChange={(e) => setValue(e.target.value)}
      />
      <Button disabled={next === initial || (!allowEmpty && !next)} onClick={() => save(next)}>
        保存
      </Button>
    </Space.Compact>
  )
}

export function CustomValues({
  workspace,
  organizationId,
  memberId,
  displayName,
}: Scope & MemberPath & { displayName: string }) {
  const path = { organizationId, memberId }
  const read = (signal: AbortSignal) =>
    client.GET(values, { params: { path, header: headers(workspace) }, signal })
  const { data, reload, status } = useRead(workspace, memberId, read)
  const { review, feedback } = useReview(workspace)
  const [saved, setSaved] = useState<Record<string, Value>>({})
  function save(field: Value, value: string) {
    const { fieldId, revision } = field
    review({
      title: "保存自定义字段",
      details: (
        <>
          {displayName} · {field.label}（{field.key}）
          <p>
            {field.value || "未设置"} → {value || "未设置"}
          </p>
        </>
      ),
      check: async (signal) =>
        (await read(signal)).data?.items.some(
          (f) => f.fieldId === fieldId && f.revision === revision && f.label === field.label
        ) === true,
      send: (signal, c) =>
        client.PUT(values, {
          params: { path, header: headers(workspace, c) },
          body: { fieldId, value, revision },
          signal,
        }),
      done: (updated) => setSaved((previous) => ({ ...previous, [fieldId]: updated })),
      failed: () => {
        setSaved({})
        reload()
      },
    })
  }
  if (!data?.items.length) return status
  return (
    <section>
      <Typography.Title level={5}>自定义字段</Typography.Title>
      {feedback}
      <Flex vertical gap="small">
        {data.items.map((original) => {
          const f = saved[original.fieldId] ?? original
          return (
            <div key={f.fieldId}>
              <Typography.Text>
                {f.label}（{f.key}）
              </Typography.Text>
              <TextEdit
                key={f.revision}
                label={f.label}
                initial={f.value}
                allowEmpty
                save={(value) => save(f, value)}
              />
            </div>
          )
        })}
      </Flex>
    </section>
  )
}
