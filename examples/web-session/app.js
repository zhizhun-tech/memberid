const byId = id => document.getElementById(id)
const channel = new BroadcastChannel("reports")
let csrf, confirmation, timer, generation = 0
let loginFailed = location.search === "?failed"
if (loginFailed) history.replaceState(null, "", location.pathname)

byId("login").href = "/login?returnTo=" + encodeURIComponent(location.pathname)

function clearView() {
  generation++
  clearTimeout(timer)
  for (const id of ["login", "report", "logout", "activity", "retry"]) byId(id).hidden = true
  byId("counts").textContent = byId("status").textContent = ""
  byId("publish").hidden = byId("cancel").hidden = true
  byId("message").textContent = ""
  csrf = confirmation = ""
}

async function check(action = "session") {
  const write = action !== "session"
  const headers = write ? { "X-CSRF-Token": csrf, "X-Confirmation": confirmation } : {}
  clearView()
  const request = generation
  const started = Date.now()
  byId("message").textContent = "Checking session…"
  try {
    const res = await fetch("/" + action, { method: write ? "POST" : "GET", headers })
    if (request !== generation) return
    const failed = loginFailed
    loginFailed = false
    if (res.status === 401) {
      byId("message").textContent = failed ? "Sign-in failed. Try again." : "Signed out"
      byId("login").hidden = false
      return
    }
    if (!res.ok && res.status !== 409 && res.status !== 503) throw new Error()
    const data = await res.json()
    if (request !== generation) return
    if (action === "logout") {
      channel.postMessage("changed")
      byId("message").textContent = data.revoked ? "Signed out" : "Signed out locally. Grant revocation was not confirmed."
      byId("login").hidden = false
      return
    }
    if (data.login) {
      location.assign(data.login)
      return
    }
    csrf = data.csrf
    if (res.status === 503) {
      byId("message").textContent = "Access check unavailable."
      byId("logout").hidden = byId("retry").hidden = false
      return
    }
    // A response may have been in flight while the machine was asleep.
    // Only recheck with a read, even when the response was to a mutation.
    const elapsed = Date.now() - started
    const lifetime = res.status === 409 ? data.expiresIn : Math.min(data.expiresIn, data.accessIn)
    if (elapsed < 0 || elapsed >= 60000 || elapsed >= lifetime) {
      timer = setTimeout(() => check(), 250)
      return
    }
    byId("logout").hidden = byId("activity").hidden = false
    if (res.status === 409) {
      byId("message").textContent = "Continue to renew access."
      timer = setTimeout(() => check(), data.expiresIn - elapsed)
      return
    }
    confirmation = data.confirmation
    byId("message").textContent = failed ? "Authentication failed. Report unchanged." :
      data.expiresIn <= 300000 ? "Session expires within five minutes." : ""
    byId("counts").textContent = data.counts
    byId("report").hidden = false
    byId("status").textContent = data.published ? "Published" : "Draft"
    byId("prepare").hidden = !data.canPublish || data.published || !!confirmation
    byId("publish").hidden = byId("cancel").hidden = !confirmation
    if (write) channel.postMessage("changed")
    // Recheck on expiry or wake. A timer never posts activity.
    timer = setTimeout(() => check(), Math.min(60000, lifetime) - elapsed)
  } catch {
    if (request !== generation) return
    clearView()
    byId("message").textContent = write ? "Action not confirmed. Check current status." : "Session check unavailable."
    byId("retry").hidden = false
  }
}

for (const id of ["logout", "activity", "prepare", "publish", "cancel"]) {
  byId(id).onclick = () => check(id)
}
byId("retry").onclick = () => check()
function reconcile() {
  if (document.hidden) clearView()
  else check()
}
channel.onmessage = reconcile
document.addEventListener("visibilitychange", reconcile)
window.addEventListener("pagehide", clearView)
window.addEventListener("pageshow", reconcile)
