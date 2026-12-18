type NamedScope = { name: string }

export function saveResourceEdit(
  before: NamedScope[],
  after: NamedScope[],
  confirmRemoval: (message: string) => boolean,
  save: () => void
) {
  const kept = new Set(after.map((scope) => scope.name))
  const removed = before.filter((scope) => !kept.has(scope.name))
  if (
    removed.length &&
    !confirmRemoval(
      `移除权限 ${removed.map((scope) => scope.name).join("、")}？依赖这些权限的批准、委托、待处理登录和整笔授权将失效，续期将停止。离线验证的令牌可能继续有效至到期。`
    )
  )
    return
  save()
}
