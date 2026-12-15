import { StrictMode } from "react"
import { createRoot } from "react-dom/client"

import "./index.css"
import App from "./App.tsx"
import { notifyInitiator } from "./confirmation"

const root = createRoot(document.getElementById("root")!)
if (window.location.pathname === "/auth/confirmation") {
  const verified = notifyInitiator(window.location.hash)
  window.history.replaceState(null, "", "/auth/confirmation")
  root.render(
    <main className="p-6">
      {verified
        ? "身份已验证，请返回原页面确认提交。"
        : "验证未完成，请返回原页面重试。"}
    </main>
  )
  window.close()
} else
  root.render(
    <StrictMode>
      <App />
    </StrictMode>
  )
