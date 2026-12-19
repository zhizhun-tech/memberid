import type { components } from "../../../contracts/generated/bff.js"
import { browserClient, type Confirmation, type Problem } from "../bff.ts"

export type Models = components["schemas"]
export const client = browserClient()

type Header = { "X-CSRF-Token": string }
type ChangeHeader = Header & { Origin: string; "X-Portal-Confirmation"?: string }
type Result<T> = Promise<{ data?: T; error?: Problem }>
export type Query<T> = (csrf: string, signal: AbortSignal) => Promise<T>
export type Change<T> = (csrf: string, signal: AbortSignal, confirmation: Confirmation) => Result<T>

export function read<T>(call: (signal: AbortSignal, header: Header) => Result<T>): Query<T> {
  return async (csrf, signal) => {
    const { data, error } = await call(signal, { "X-CSRF-Token": csrf })
    if (!data || error)
      throw new Error(
        error?.status === 403
          ? "当前身份无权查看"
          : error?.status === 404
            ? "未找到记录"
            : error?.status === 400
              ? "请核对输入"
              : "暂时无法查询，请重试"
      )
    return data
  }
}

export function write<T>(call: (signal: AbortSignal, header: ChangeHeader) => Result<T>): Change<T> {
  return (csrf, signal, confirmation) =>
    call(signal, {
      Origin: window.location.origin,
      "X-CSRF-Token": csrf,
      "X-Portal-Confirmation": confirmation.state,
    })
}
