import { Button, Checkbox, Input, Modal, Tag } from "antd"
import { useState } from "react"
import * as api from "./registration.ts"
import type { Models } from "./transport.ts"
import { Identifier, lines, type Scope, useQuery, useReview } from "./tasks.tsx"

type Destination = Models["LogoutDestination"]

export function Destinations({ workspace }: Scope) {
  const [editing, edit] = useState<Destination | "new">()
  const item = editing === "new" ? undefined : editing
  const load = api.listLogoutDestinations()
  const { data, status, reload } = useQuery(workspace, "logout", load)
  const { review, dialog, feedback } = useReview(workspace)
  const unchanged = (row: Destination) => (list: Models["LogoutDestinationList"]) =>
    list.items.some((current) => current.id === row.id && current.revision === row.revision)
  function done() {
    edit(undefined)
    reload()
  }
  function save(form: FormData) {
    const body = {
      hostname: String(form.get("hostname")).trim(),
      port: Number(form.get("port")),
      networks: lines(String(form.get("networks"))),
      enabled: form.has("enabled"),
      note: String(form.get("note")).trim(),
    }
    const change = item
      ? api.replaceLogoutDestination(item.id, { ...body, expectedRevision: item.revision })
      : api.createLogoutDestination(body)
    review(
      "保存私网退出地址",
      <div className="app-preview">
        <strong>
          {body.hostname}:{body.port}
        </strong>
        {body.networks.join("\n")}
        {body.enabled ? "将允许向上述网段发送后通道登出通知。" : "将停用此地址的私网通知。"}
      </div>,
      change,
      load,
      item ? unchanged(item) : () => true,
      done
    )
  }
  return (
    <>
      <div className="app-toolbar">
        <h2>私网退出地址</h2>
        <Button type="primary" onClick={() => edit("new")}>
          添加地址
        </Button>
      </div>
      {status}
      {feedback}
      {data && !data.items?.length && <p>尚未添加私网退出地址</p>}
      <ul className="app-list">
        {data?.items?.map((row) => (
          <li key={row.id}>
            <div>
              <Identifier name={row.hostname + ":" + row.port} id={row.id} />
              <code>{row.networks.join(" · ")}</code>
            </div>
            <Tag color={row.enabled ? "green" : "default"}>{row.enabled ? "已启用" : "已停用"}</Tag>
            <Button onClick={() => edit(row)}>编辑</Button>
            <Button
              danger
              onClick={() =>
                review(
                  "删除私网退出地址",
                  <>
                    <Identifier name={row.hostname + ":" + row.port} id={row.id} />
                    <p>关联应用可能无法收到登出通知。</p>
                  </>,
                  api.deleteLogoutDestination(row.id, { expectedRevision: row.revision }),
                  load,
                  unchanged(row),
                  done
                )
              }
            >
              删除
            </Button>
          </li>
        ))}
      </ul>
      {editing && (
        <Modal open footer={null} title={item ? "编辑地址" : "添加地址"} onCancel={() => edit(undefined)}>
          <form
            className="app-fields"
            onSubmit={(event) => {
              event.preventDefault()
              save(new FormData(event.currentTarget))
            }}
          >
            <label>
              主机名
              <Input required name="hostname" defaultValue={item?.hostname} />
            </label>
            <label>
              端口
              <Input
                required
                type="number"
                min={1}
                max={65535}
                name="port"
                defaultValue={item?.port ?? 443}
              />
            </label>
            <label>
              允许的网段（每行一个）
              <Input.TextArea required name="networks" defaultValue={item?.networks.join("\n")} />
            </label>
            <label>
              备注
              <Input name="note" defaultValue={item?.note} />
            </label>
            <Checkbox name="enabled" defaultChecked={item?.enabled}>
              启用
            </Checkbox>
            <Button type="primary" htmlType="submit">
              核对设置
            </Button>
          </form>
        </Modal>
      )}
      {dialog}
    </>
  )
}
