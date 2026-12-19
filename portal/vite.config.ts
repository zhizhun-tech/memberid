import { defineConfig } from "vite"

export default defineConfig({
  build: {
    rolldownOptions: {
      onwarn(warning, report) {
        // The entire output runs in the browser. Ant Design's React
        // Server Components boundary has no work to do in this bundle.
        if (
          warning.code === "MODULE_LEVEL_DIRECTIVE" &&
          warning.message.includes('"use client"') &&
          /node_modules\/(antd|@ant-design)\//.test(warning.message)
        )
          return
        report(warning)
      },
    },
  },
})
