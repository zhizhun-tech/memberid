import { useEffect, useState } from "react"
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from "@/components/ui/alert-dialog"
import { buttonVariants } from "@/components/ui/button"
import { confirmationEvent, type PendingAction } from "@/confirmation"

export function ConfirmationDialog({ csrf }: { csrf: string }) {
  const [action, setAction] = useState<PendingAction>()
  const [result, setResult] = useState<"verified" | "failed">()

  useEffect(() => {
    let pending: PendingAction | undefined
    function open(event: Event) {
      const next = (event as CustomEvent<PendingAction>).detail
      if (next.csrf !== csrf || pending) return
      event.preventDefault()
      pending = next
      setResult(undefined)
      setAction({
        ...next,
        finish: (approved) => {
          pending = undefined
          setAction(undefined)
          next.finish(approved)
        },
      })
    }
    window.addEventListener(confirmationEvent, open)
    return () => {
      window.removeEventListener(confirmationEvent, open)
      pending?.finish(false)
    }
  }, [csrf])

  useEffect(() => {
    if (!action) return
    const channel = new BroadcastChannel(action.state)
    channel.onmessage = ({ data }) => {
      if (data === "verified" || data === "failed") setResult(data)
    }
    return () => channel.close()
  }, [action])

  if (!action) return null
  return (
    <AlertDialog
      open
      onOpenChange={(open) => {
        if (!open) action.finish(false)
      }}
    >
      <AlertDialogContent>
        <AlertDialogHeader>
          <AlertDialogTitle>{action.label}</AlertDialogTitle>
          <AlertDialogDescription className="break-all">
            {action.target}
          </AlertDialogDescription>
        </AlertDialogHeader>
        <p role="status" className="text-sm">
          {result === "verified"
            ? "身份已验证，请确认提交。"
            : result === "failed"
              ? "身份验证未通过，请取消后重试。"
              : "请在新标签页重新验证当前身份，返回后确认提交。"}
        </p>
        <AlertDialogFooter>
          <AlertDialogCancel>取消</AlertDialogCancel>
          {result === "verified" ? (
            <AlertDialogAction onClick={() => action.finish(true)}>
              确认提交
            </AlertDialogAction>
          ) : !result ? (
            <a
              className={buttonVariants()}
              href={action.authorizationUrl}
              target="_blank"
              rel="noopener noreferrer"
            >
              验证身份
            </a>
          ) : null}
        </AlertDialogFooter>
      </AlertDialogContent>
    </AlertDialog>
  )
}
