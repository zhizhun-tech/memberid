import { Alert, Button, Flex, Spin, Typography } from "antd"
import { useEffect, useEffectEvent, useState, type ReactNode } from "react"
import type { components } from "../../contracts/generated/bff.js"
import { browserClient, type Confirmation, type Problem } from "./bff.ts"
import { SensitiveReview } from "./review.tsx"
import type { Workspace } from "./session.ts"
import "./people.css"

export type People = components["schemas"]
export type Scope = { workspace: Workspace; organizationId: string }
export type Call<T> = Promise<{ data?: T; error?: Problem }>
export const client = browserClient()
export const organizations = "/bff/v1/organizations"
export const organization = `${organizations}/{organizationId}` as const
export const members = `${organization}/members` as const
export const member = `${members}/{memberId}` as const

export function RecordName({
  record,
  open,
  compact,
  children,
}: {
  record: { id: string; displayName: string }
  open: () => void
  compact: boolean
  children?: ReactNode
}) {
  return (
    <Flex vertical align="start">
      <Button
        type="link"
        style={{ padding: 0, height: "auto", whiteSpace: "normal", textAlign: "start" }}
        onClick={open}
      >
        {record.displayName}
      </Button>
      {children}
      {!compact && (
        <Typography.Text type="secondary" title={record.id} copyable={{ text: record.id }}>
          {record.id.slice(0, 8)}…{record.id.slice(-4)}
        </Typography.Text>
      )}
    </Flex>
  )
}

export function headers(workspace: Workspace, confirmation?: Confirmation) {
  return {
    "X-CSRF-Token": workspace.session.csrf,
    Origin: window.location.origin,
    "X-Portal-Confirmation": confirmation?.state,
    "MemberID-Confirm-Impact": confirmation?.impact,
  }
}

export function message(error?: Problem) {
  switch (error?.status) {
    case 400:
    case 422:
      return "输入有误，请检查后重试"
    case 401:
      return "请重新验证登录状态"
    case 403:
      return "当前身份无权访问"
    case 404:
      return "未找到记录"
    case 409:
      return "数据已变化，请重新查询"
    case 429:
      return "请求频繁，请稍后再试"
    default:
      return "暂时无法访问，请稍后重试"
  }
}

export function useRead<T>(
  workspace: Workspace,
  key: string,
  read: (signal: AbortSignal) => Call<T>,
  describe: (error?: Problem) => string = message
) {
  const [revision, setRevision] = useState(0)
  const [result, setResult] = useState<{
    key: string
    revision: number
    data?: T
    error?: string
  }>()
  const query = useEffectEvent(read)
  const { signal } = workspace
  useEffect(() => {
    const controller = new AbortController()
    const current = () => !controller.signal.aborted && !signal.aborted
    void query(AbortSignal.any([signal, controller.signal, AbortSignal.timeout(30000)]))
      .then(({ data, error }) => {
        if (current())
          setResult({ key, revision, data, error: data == null ? describe(error) : undefined })
      })
      .catch(() => {
        if (current()) setResult({ key, revision, error: message() })
      })
    return () => controller.abort()
  }, [key, revision, signal, describe])
  const ready = result?.key === key && result.revision === revision
  const reload = () => setRevision((r) => r + 1)
  const status = !ready ? (
    <Spin size="small" />
  ) : result.error ? (
    <Alert
      showIcon
      type="error"
      title={result.error}
      action={<Button onClick={reload}>重试</Button>}
    />
  ) : null
  return { data: ready ? result.data : undefined, loading: !ready, reload, status }
}

export function useCursor() {
  const [stack, setStack] = useState<string[]>([])
  return {
    after: stack.at(-1),
    reset: () => setStack([]),
    controls: (next?: string) =>
      (stack.length > 0 || next) && (
        <div className="people-pager">
          <Button disabled={!stack.length} onClick={() => setStack(stack.slice(0, -1))}>
            上一页
          </Button>
          <span>第 {stack.length + 1} 页</span>
          <Button disabled={!next} onClick={() => next && setStack([...stack, next])}>
            下一页
          </Button>
        </div>
      ),
  }
}

export function useReview(workspace: Workspace) {
  const [dialog, open] = useState<ReactNode>()
  const [outcome, setOutcome] = useState("")
  function review<T>(options: {
    title: string
    details: ReactNode
    check: (signal: AbortSignal) => Promise<boolean>
    send: (signal: AbortSignal, confirmation: Confirmation) => Call<T>
    done: (data: T) => void
    failed?: () => void
  }) {
    let accepted: T
    setOutcome("")
    open(
      <SensitiveReview
        workspace={workspace}
        title={options.title}
        check={options.check}
        submit={async (signal, confirmation) => {
          const { data, error } = await options.send(signal, confirmation)
          if (error) return error
          if (data == null) throw new Error("Missing operation result")
          accepted = data
        }}
        close={(result) => {
          open(undefined)
          if (result === "success") {
            setOutcome("已完成" + options.title)
            options.done(accepted)
          }
          if (result === "reload") {
            setOutcome("请核对最新记录后重新操作")
            options.failed?.()
          }
        }}
      >
        {options.details}
      </SensitiveReview>
    )
  }
  return {
    review,
    feedback: (
      <>
        <div className="people-outcome" role="status">
          {outcome}
        </div>
        {dialog}
      </>
    ),
  }
}
