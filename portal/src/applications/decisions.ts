import type { Models } from "./transport.ts"

export const consentLabels = {
  member: "成员或管理员可同意",
  administrator: "仅管理员可同意",
}

type Decision = Models["APIDecision"]
type Selection = Models["APIScopeSelection"]

// Only an API owner restriction narrows downstream decisions. Removing a
// declaration leaves the consuming organization's choices alone.
export function editScopes(
  initial: Decision[],
  decisions: Decision[],
  index: number,
  scopes: string[]
): Decision[] {
  return decisions.map((d, i) => {
    if (i < index || (i > index && decisions[index].authority === "client")) return d
    const kept = i === index ? scopes : d.scopes.filter((scope) => scopes.includes(scope))
    if (d.authority !== "consumer") return { ...d, scopes: kept }
    const expanded = kept.some((scope) => !d.scopes.includes(scope))
    return {
      ...d,
      scopes: kept,
      preauthorized: !!(kept.length && !expanded && d.preauthorized),
      offlineConsent: kept.length && !expanded && d.preauthorized ? d.offlineConsent : undefined,
      selections: kept.flatMap<Selection>((scope) => {
        const draft = d.selections?.find((rule) => rule.scope === scope)
        if (draft) return [draft]
        // Toggling a retained approval off and on is not a new approval.
        // A missing list on the original review must stay incomplete.
        if (initial[i].scopes.includes(scope))
          return initial[i].selections?.filter((rule) => rule.scope === scope) ?? []
        return [{ scope, mode: "all" }]
      }),
    }
  })
}
export function updateLists(
  d: Decision,
  targets: string[],
  transform: (previous?: Selection) => Omit<Selection, "scope">
): Decision {
  return {
    ...d,
    selections: d.scopes.flatMap((scope) => {
      const previous = d.selections?.find((rule) => rule.scope === scope)
      if (!targets.includes(scope)) return previous ? [previous] : []
      return [{ scope, ...transform(previous) }]
    }),
  }
}
function sameRule(rule: Selection, before?: Selection) {
  if (!before || before.mode !== rule.mode) return false
  if (rule.mode === "all") return true
  return (["memberIds", "groupIds"] as const).every(
    (k) => (before[k] ?? []).toSorted().join() === (rule[k] ?? []).toSorted().join()
  )
}

export function selectionChanges(before: Selection[] = [], after: Selection[] = []) {
  return [...new Set([...before, ...after].map((rule) => rule.scope))].flatMap((scope) => {
    const previous = before.find((rule) => rule.scope === scope)
    const proposed = after.find((rule) => rule.scope === scope)
    return proposed && sameRule(proposed, previous) ? [] : [{ scope, previous, proposed }]
  })
}

export function changes(initial: Decision[], values: Decision[]): Decision[] {
  return values.map((value, i) => {
    if (value.authority !== "consumer") return value
    const edited = value.selections?.filter(
      (rule) =>
        !sameRule(
          rule,
          initial[i].selections?.find((before) => before.scope === rule.scope)
        )
    )
    return { ...value, selections: edited?.length ? edited : undefined }
  }).filter((value, i) => !(value.authority === "resource" && value.useDefaults && initial[i].useDefaults))
}
