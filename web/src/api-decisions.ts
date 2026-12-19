export type ScopeSelection = {
  scope: string
  mode: "all" | "selected"
  memberIds: string[]
  groupIds: string[]
}

export type Decision = {
  authority: "resource" | "client" | "consumer"
  scopes: string[]
  preauthorized: boolean
  selections?: ScopeSelection[]
}

export function changeDecision(
  decisions: Decision[],
  index: number,
  scopes: string[],
  preauthorized?: boolean
): Decision[] {
  return decisions.map((decision, i) => {
    if (i < index) return decision
    const kept =
      i === index
        ? scopes
        : decision.scopes.filter((name) => scopes.includes(name))
    const expanded = kept.some((name) => !decision.scopes.includes(name))
    return {
      ...decision,
      scopes: kept,
      ...(decision.selections && {
        selections: decision.selections.filter((s) => kept.includes(s.scope)),
      }),
      preauthorized:
        decision.authority === "consumer" &&
        kept.length > 0 &&
        (preauthorized ?? (!expanded && decision.preauthorized)),
    }
  })
}

export function updateSelections(
  decision: Decision,
  targets: string[],
  update: (
    previous: ScopeSelection | undefined
  ) => Omit<ScopeSelection, "scope">
): Decision {
  return {
    ...decision,
    selections: decision.scopes.flatMap((scope) => {
      const current = decision.selections?.find((s) => s.scope === scope)
      if (!targets.includes(scope)) return current ? [current] : []
      return [{ ...update(current), scope }]
    }),
  }
}

export function sameSelection(a?: ScopeSelection, b?: ScopeSelection) {
  return (
    a?.mode === b?.mode &&
    a?.memberIds.join() === b?.memberIds.join() &&
    a?.groupIds.join() === b?.groupIds.join()
  )
}

export function selectionChanges(
  original: ScopeSelection[] = [],
  draft: ScopeSelection[] = []
) {
  const scopes = new Set([...original, ...draft].map((s) => s.scope))
  return [...scopes].flatMap((scope) => {
    const before = original.find((s) => s.scope === scope)
    const after = draft.find((s) => s.scope === scope)
    return sameSelection(before, after) ? [] : [{ scope, before, after }]
  })
}

// Each save includes complete approval decisions but only edited selections.
export function decisionChanges(before: Decision[], draft: Decision[]) {
  return draft.map((d, i) =>
    d.authority !== "consumer"
      ? d
      : {
          ...d,
          selections: d.selections?.filter(
            (s) =>
              !sameSelection(
                s,
                before[i].selections?.find((v) => v.scope === s.scope)
              )
          ),
        }
  )
}
