import type { OIDCApplication } from "./OIDCApplications"

// Retain the server's order. A new row joins the current view until reload.
export function saveApplicationRow(
  items: readonly OIDCApplication[],
  saved: OIDCApplication
) {
  const index = items.findIndex((item) => item.clientId === saved.clientId)
  return index < 0 ? [...items, saved] : items.with(index, saved)
}
