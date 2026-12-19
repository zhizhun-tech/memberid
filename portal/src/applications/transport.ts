import type { components } from "../../../contracts/generated/bff.js"
import { browserClient, type Confirmation, type Problem } from "../bff.ts"

export type Models = components["schemas"]
export const client = browserClient()

type Header = { "X-CSRF-Token": string }
type ChangeHeader = Header & { Origin: string; "X-Portal-Confirmation"?: string }
type Result<T> = Promise<{ data?: T; error?: Problem }>
export type Query<T> = (csrf: string, signal: AbortSignal) => Result<T>
export type Change<T> = (csrf: string, signal: AbortSignal, confirmation: Confirmation) => Result<T>

export function read<T>(call: (signal: AbortSignal, header: Header) => Result<T>): Query<T> {
  return (csrf, signal) => call(signal, { "X-CSRF-Token": csrf })
}

export function write<T>(call: (signal: AbortSignal, header: ChangeHeader) => Result<T>): Change<T> {
  return (csrf, signal, confirmation) =>
    call(signal, {
      Origin: window.location.origin,
      "X-CSRF-Token": csrf,
      "X-Portal-Confirmation": confirmation.state,
    })
}
