export type Decision = {
  authority: "resource" | "client" | "consumer"
  scopes: string[]
  preauthorized: boolean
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
      preauthorized:
        decision.authority === "consumer" &&
        kept.length > 0 &&
        (preauthorized ?? (!expanded && decision.preauthorized)),
    }
  })
}
