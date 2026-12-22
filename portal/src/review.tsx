import { Alert, Button, Modal } from "antd"
import { useEffect, useRef, useState, type ReactNode } from "react"
import { browserAPI, type Confirmation, type Problem } from "./bff.ts"
import type { Workspace } from "./session.ts"

const api = browserAPI()

type Props = {
  workspace: Workspace
  title: string
  children: ReactNode
  check: (signal: AbortSignal) => Promise<boolean>
  submit: (signal: AbortSignal, confirmation: Confirmation) => Promise<Problem | undefined>
  close: (result: "cancel" | "success" | "reload") => void
}

// One mounted dialog owns one immutable target and operation. Verification
// only schedules a fresh read. Only an explicit click may submit a write.
export function SensitiveReview({ workspace, title, children, check, submit, close }: Props) {
  const {
    signal,
    session: { csrf },
  } = workspace
  const [challenge, setChallenge] = useState<Problem["verification"]>()
  const [impact, setImpact] = useState<Problem["impact"]>()
  const [phase, setPhase] = useState<
    "review" | "waiting" | "checking" | "verified" | "saving" | "error"
  >("review")
  const [message, setMessage] = useState("")
  const [lifetime] = useState(() => new AbortController())
  const busy = useRef(false)
  const pending = useRef<string>(undefined)
  function requestSignal() {
    return AbortSignal.any([signal, lifetime.signal, AbortSignal.timeout(30000)])
  }
  useEffect(
    () => () => {
      lifetime.abort()
    },
    [lifetime]
  )
  useEffect(() => {
    if (!challenge) return
    const ref = challenge.state
    pending.current = ref
    return () => {
      if (pending.current === ref) {
        // Navigation and local cancellation never trigger a resubmission.
        void api.cancelConfirmation(csrf, AbortSignal.timeout(10000), ref).catch(() => {})
      }
    }
  }, [challenge, csrf])
  useEffect(() => {
    if (!challenge || phase !== "waiting") return
    const channel = new BroadcastChannel("memberid-review-" + challenge.state)
    channel.onmessage = (event) => {
      if (event.data === "verified") setPhase("checking")
    }
    return () => channel.close()
  }, [challenge, phase])
  useEffect(() => {
    if (phase !== "checking") return
    const abort = new AbortController()
    const request = AbortSignal.any([
      signal,
      lifetime.signal,
      abort.signal,
      AbortSignal.timeout(20000),
    ])
    void check(request)
      .then((ok) => {
        if (abort.signal.aborted || lifetime.signal.aborted || signal.aborted) return
        if (ok) {
          setPhase("verified")
          return
        }
        setMessage("目标或权限已变化，请重新查询")
        setPhase("error")
      })
      .catch(() => {
        if (abort.signal.aborted || lifetime.signal.aborted || signal.aborted) return
        setMessage("无法核对目标，请重新查询")
        setPhase("error")
      })
    return () => abort.abort()
  }, [phase, check, signal, lifetime])
  async function send() {
    if (busy.current || (phase !== "review" && phase !== "verified")) return
    busy.current = true
    setPhase("saving")
    try {
      const error = await submit(requestSignal(), {
        state: pending.current,
        impact: impact?.confirmation,
      })
      if (signal.aborted || lifetime.signal.aborted) return
      pending.current = undefined
      if (!error) {
        close("success")
        return
      }
      if (error.code === "insufficient_user_authentication" && error.verification) {
        setChallenge(error.verification)
        setPhase("waiting")
        return
      }
      if (error.code === "administrator_impact_required" && error.impact?.confirmation) {
        setChallenge(undefined)
        setImpact(error.impact)
        setPhase("review")
        return
      }
      if (error.code === "verified_domain_required") {
        setMessage("请先为 API 所属组织验证域名，或清空自定义 URI 使用默认 URI")
        setPhase("error")
        return
      }
      setMessage(
        error.status === 400 || error.status === 422
          ? "输入有误，请检查后重新操作"
          : error.status === 429
            ? "操作频繁，请稍后核对结果"
            : error.status === 409
              ? "确认已失效，请重新查询"
              : error.status === 403
                ? "当前身份无权提交，请核对权限"
                : error.status === 401
                  ? "请重新登录后核对结果"
                  : "提交结果未知，请核对目标和操作记录"
      )
      setPhase("error")
    } catch {
      if (!signal.aborted && !lifetime.signal.aborted) {
        setMessage("提交结果未知，请核对目标和操作记录")
        setPhase("error")
      }
    } finally {
      busy.current = false
    }
  }
  const saving = phase === "saving"
  function cancel() {
    if (!busy.current) close(phase === "error" ? "reload" : "cancel")
  }
  return (
    <Modal
      open
      title={title}
      onCancel={cancel}
      closable={!saving}
      keyboard={!saving}
      footer={
        <div className="review-actions">
          <Button disabled={saving} onClick={cancel}>
            {phase === "error" ? "关闭" : "取消"}
          </Button>
          {phase === "waiting" && challenge ? (
            <Button
              type="primary"
              href={challenge.authorizationUrl}
              target="_blank"
              rel="noopener noreferrer"
            >
              验证身份
            </Button>
          ) : (
            phase !== "error" && (
              <Button
                type="primary"
                loading={saving || phase === "checking"}
                onClick={() => void send()}
              >
                确认提交
              </Button>
            )
          )}
        </div>
      }
    >
      <div className="review-target">{children}</div>
      {impact && (
        <Alert
          type="warning"
          showIcon
          title={
            impact.losesLastAdministrator
              ? "将失去最后一名管理员"
              : impact.losesOwnAccess
                ? "你将失去管理权限"
                : "请核对权限变更"
          }
          description={
            <>
              影响 {impact.affectedMembers} 名成员，剩余 {impact.remainingAdministrators}{" "}
              名管理员。需恢复权限时，请联系
              {impact.recovery === "installation_operator" ? "安装运维人员" : "平台管理员"}。
            </>
          }
        />
      )}
      <div className="review-status" role={message ? "alert" : "status"}>
        {message ||
          (phase === "waiting"
            ? "请在新标签页重新登录，验证后返回此处核对"
            : phase === "checking"
              ? "正在核对目标"
              : phase === "verified"
                ? "身份已验证，请再次核对变更"
                : "")}
      </div>
    </Modal>
  )
}
