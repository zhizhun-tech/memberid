import { useState, type FormEvent } from "react"
import { Button } from "@/components/ui/button"
import {
  Dialog,
  DialogContent,
  DialogHeader,
  DialogTitle,
  DialogFooter,
} from "@/components/ui/dialog"
import { Field, FieldLabel } from "@/components/ui/field"
import { Input } from "@/components/ui/input"
import { Textarea } from "@/components/ui/textarea"

type Destination = {
  id: string
  hostname: string
  port: number
  networks: string[]
  note: string
  enabled: boolean
  revision: number
}
type Request = <T>(path: string, init?: RequestInit) => Promise<T>
const path = "/api/oidc-private-logout-destinations"
const blank: Destination = {
  id: "",
  hostname: "",
  port: 443,
  networks: [],
  note: "",
  enabled: false,
  revision: 0,
}

export function LogoutDestinations({
  request,
  csrf,
}: {
  request: Request
  csrf: string
}) {
  const [show, setShow] = useState(false)
  const [items, setItems] = useState<Destination[]>([])
  const [edit, setEdit] = useState<Destination>()
  const [remove, setRemove] = useState<Destination>()
  const [pending, setPending] = useState(false)
  const [error, setError] = useState("")
  async function run(operation: () => Promise<void>) {
    setPending(true)
    setError("")
    try {
      await operation()
    } catch (e) {
      setError(e instanceof Error ? e.message : "操作失败，请重试。")
    } finally {
      setPending(false)
    }
  }
  function open() {
    setItems([])
    setShow(true)
    void run(async () =>
      setItems((await request<{ items: Destination[] }>(path)).items)
    )
  }
  function closeEditor() {
    setEdit(undefined)
    setRemove(undefined)
    setError("")
  }
  function change(item: Destination, values?: object) {
    void run(async () => {
      const saved = await request<Destination>(
        item.id ? path + "/" + item.id : path,
        {
          method: !values ? "DELETE" : item.id ? "PUT" : "POST",
          headers: { "Content-Type": "application/json", "X-CSRF-Token": csrf },
          body: JSON.stringify({ ...values, expectedRevision: item.revision }),
        }
      )
      setItems((old) =>
        !values
          ? old.filter((row) => row.id !== item.id)
          : item.id
            ? old.map((row) => (row.id === item.id ? saved : row))
            : [...old, saved]
      )
      closeEditor()
    })
  }
  function submit(e: FormEvent<HTMLFormElement>) {
    e.preventDefault()
    if (!edit || pending) return
    const form = new FormData(e.currentTarget)
    const field = (name: string) => String(form.get(name) ?? "").trim()
    change(edit, {
      hostname: field("hostname"),
      port: Number(field("port")),
      networks: field("networks").split(/\s+/),
      note: field("note"),
      enabled: form.has("enabled"),
    })
  }
  return (
    <>
      <Button variant="outline" onClick={open}>
        后通道登出私网规则
      </Button>
      <Dialog
        open={show}
        onOpenChange={(v) => {
          if (!pending) {
            setShow(v)
            closeEditor()
          }
        }}
      >
        <DialogContent className="max-h-[calc(100dvh-2rem)] overflow-y-auto sm:max-w-xl">
          <DialogHeader>
            <DialogTitle>
              {remove
                ? "移除私网规则"
                : edit
                  ? edit.id
                    ? "编辑私网规则"
                    : "添加私网规则"
                  : "后通道登出私网规则"}
            </DialogTitle>
          </DialogHeader>
          {edit ? (
            <form id="private-logout" className="grid gap-4" onSubmit={submit}>
              <div className="grid gap-3 sm:grid-cols-[1fr_7rem]">
                <Field>
                  <FieldLabel htmlFor="private-host">完整域名</FieldLabel>
                  <Input
                    id="private-host"
                    name="hostname"
                    maxLength={253}
                    required
                    defaultValue={edit.hostname}
                    placeholder="app.example.com"
                  />
                </Field>
                <Field>
                  <FieldLabel htmlFor="private-port">HTTPS 端口</FieldLabel>
                  <Input
                    id="private-port"
                    name="port"
                    type="number"
                    min={1}
                    max={65535}
                    required
                    defaultValue={edit.port}
                  />
                </Field>
              </div>
              <Field>
                <FieldLabel htmlFor="private-networks">
                  私网 IP 或 CIDR（每行一个）
                </FieldLabel>
                <Textarea
                  name="networks"
                  id="private-networks"
                  required
                  defaultValue={edit.networks.join("\n")}
                  rows={4}
                />
              </Field>
              <Field>
                <FieldLabel htmlFor="private-note">备注</FieldLabel>
                <Input
                  name="note"
                  id="private-note"
                  maxLength={256}
                  defaultValue={edit.note}
                />
              </Field>
              <label className="flex items-center gap-2 text-sm">
                <input
                  type="checkbox"
                  name="enabled"
                  defaultChecked={edit.enabled}
                />
                在本实例启用
              </label>
              <p className="text-sm text-muted-foreground">
                启用后，各组织的客户端都可以向该域名和端口下匹配的私网地址发送登出通知。
              </p>
            </form>
          ) : remove ? (
            <p className="text-sm break-all">
              移除 {remove.hostname}:{remove.port}{" "}
              后，匹配此规则的私网投递和重试将被阻止。
            </p>
          ) : (
            <div className="divide-y">
              {!items.length && !error && (
                <p className="text-sm">
                  {pending ? "正在加载…" : "尚未配置私网规则"}
                </p>
              )}
              {items.map((item) => (
                <div
                  key={item.id}
                  className="flex flex-wrap items-center gap-2 py-3"
                >
                  <div className="min-w-0 flex-1 basis-48 text-sm break-all">
                    <div>
                      {item.hostname}:{item.port} ·{" "}
                      {item.enabled ? "已启用" : "已停用"}
                    </div>
                    <div className="text-muted-foreground">
                      {item.networks.join("、")}
                    </div>
                    {item.note}
                  </div>
                  <Button
                    variant="outline"
                    disabled={pending}
                    onClick={() => setEdit(item)}
                  >
                    编辑
                  </Button>
                  <Button
                    variant="ghost"
                    disabled={pending}
                    onClick={() => setRemove(item)}
                  >
                    移除
                  </Button>
                </div>
              ))}
            </div>
          )}
          <div className="min-h-5 text-sm text-destructive" role="alert">
            {error}
          </div>
          <DialogFooter>
            {edit || remove ? (
              <Button
                variant="outline"
                disabled={pending}
                onClick={closeEditor}
              >
                取消
              </Button>
            ) : null}
            {edit ? (
              <Button type="submit" form="private-logout" disabled={pending}>
                保存
              </Button>
            ) : remove ? (
              <Button
                variant="destructive"
                disabled={pending}
                onClick={() => change(remove)}
              >
                确认移除
              </Button>
            ) : (
              <Button disabled={pending} onClick={() => setEdit(blank)}>
                添加规则
              </Button>
            )}
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </>
  )
}
