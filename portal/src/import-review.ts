import type { components } from "../../contracts/generated/bff.js"
type Schema = components["schemas"]
export type Candidate = Schema["DirectoryCandidate"]
export type Source = Schema["DirectorySource"]
export type Failure = Schema["Problem"]
type Call<T> = Promise<{ data?: T; error?: Failure }>
type Preview = Schema["BatchPreviewRow"]
export type Row = {
  person: Candidate
  preview?: Preview
  issue?: string
  result?: Schema["EmployeeProvisioning"]
}
export type ImportAPI = {
  evidence: (row: Candidate) => Call<Schema["BatchEvidence"]>
  review: (evidence: string[]) => Call<Schema["BatchReview"]>
  confirm: (row: Candidate, confirmation: string) => Call<Schema["EmployeeProvisioning"]>
}

const failures: Record<string, string> = {
  directory_permission_denied: "身份源缺少通讯录权限",
  provider_authorization_revoked: "身份源授权已撤销",
  provider_authorization_denied: "身份源授权被拒绝",
  provider_rate_limited: "上游请求频繁，请稍后重新核验",
  provider_unavailable: "身份源暂时不可用",
  directory_ineligible: "员工或连接不可用",
  directory_identity_unverified: "无法确认员工身份，请重新选择",
  review_changed: "核验结果已变化，请重新预览",
  conflict: "选择已失效，请重新选择",
}
export function explain(error?: Failure, writing = false) {
  const text =
    (error && failures[error.code]) ||
    (error?.status === 401
      ? "请重新登录"
      : error?.status === 403
        ? "当前身份无权操作"
        : error?.status === 400
          ? "请检查输入或重新选择员工"
          : error?.status === 429
            ? "请求频繁，请稍后重试"
            : writing
              ? "提交结果未知，请核对成员记录后重新预览"
              : "未能完成核验，请稍后重试")
  return [text, error?.operation, error?.requestReference].filter(Boolean).join(" · ")
}

function stop(error?: Failure) {
  return !error || [401, 403, 429, 503].includes(error.status)
}
async function request<T>(call: () => Call<T>) {
  try {
    return await call()
  } catch {
    return { data: undefined, error: undefined }
  }
}

// Return a new decision for every selected employee. Failed evidence never
// enters the set used to compare proposed usernames.
export async function inspect(
  api: ImportAPI,
  people: Candidate[],
  signal: AbortSignal,
  progress: (done: number) => void
): Promise<Row[]> {
  const rows: Row[] = people.map((person) => ({ person, issue: "尚未核验" }))
  if (!rows.length || signal.aborted) return rows
  const accepted: Row[] = [],
    evidence: string[] = []
  for (const [index, row] of rows.entries()) {
    if (signal.aborted) return rows
    const { data, error } = await request(() => api.evidence(row.person))
    progress(index + 1)
    if (!data) {
      row.issue = explain(error)
      if (stop(error)) return rows
      continue
    }
    evidence.push(data.evidence)
    accepted.push(row)
  }
  if (!accepted.length || signal.aborted) return rows
  const { data, error } = await request(() => api.review(evidence))
  for (const row of accepted) row.issue = data ? "重复员工或核验结果缺失" : explain(error)
  for (const [index, row] of accepted.entries()) {
    const matches = data?.items.filter((item) => item.index === index)
    if (matches?.length !== 1) continue
    const [item] = matches
    row.issue = item.confirmation || item.rejectCreation ? undefined : "缺少确认凭据，请重新预览"
    row.preview = item
  }
  return rows
}

export function ready(row: Row) {
  return (
    !row.result &&
    !row.issue &&
    !!row.preview &&
    !row.preview.rejectCreation &&
    !!row.preview.confirmation
  )
}

// Only the current explicit decision can start this pass. Consume all
// pending approvals before the first write, including any interrupted rows.
export async function submitRows(
  api: ImportAPI,
  rows: Row[],
  signal: AbortSignal,
  show: (rows: Row[]) => void
) {
  const current = rows.map((row) => (ready(row) ? { person: row.person, issue: "尚未提交" } : row))
  show(current.slice())
  for (const [index, row] of rows.entries()) {
    if (signal.aborted) return
    if (!ready(row)) continue
    const confirmation = row.preview?.confirmation
    if (!confirmation) continue
    const { data, error } = await request(() => api.confirm(row.person, confirmation))
    if (signal.aborted) return
    current[index] = {
      person: row.person,
      result: data,
      issue: data ? undefined : explain(error, true),
    }
    show(current.slice())
    if (!data && stop(error)) return
  }
}
