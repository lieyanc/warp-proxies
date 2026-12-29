import fs from "node:fs"
import path from "node:path"
import { gzipSync } from "node:zlib"
import { defineConfig, type Plugin } from "vite"
import react from "@vitejs/plugin-react"
import tailwindcss from "@tailwindcss/vite"

const outDir = path.resolve(import.meta.dirname, "../internal/web/dist")

function prepareEmbeddedAssets(): Plugin {
  return {
    name: "prepare-embedded-assets",
    apply: "build",
    writeBundle(_, bundle) {
      // Compress the final emitted bytes once, outside the request path.
      for (const { fileName } of Object.values(bundle)) {
        if (!/\.(js|css)$/.test(fileName)) continue
        const file = path.join(outDir, fileName)
        const bytes = fs.readFileSync(file)
        if (bytes.length >= 1024) fs.writeFileSync(file + ".gz", gzipSync(bytes, { level: 9 }))
      }
    },
    closeBundle() {
      fs.mkdirSync(outDir, { recursive: true })
      const keepPath = path.join(outDir, ".gitkeep")
      if (!fs.existsSync(keepPath)) {
        fs.writeFileSync(keepPath, "")
      }
    },
  }
}

export default defineConfig({
  base: "/",
  plugins: [react(), tailwindcss(), prepareEmbeddedAssets()],
  resolve: {
    alias: {
      "@": path.resolve(import.meta.dirname, "./src"),
    },
  },
  build: {
    outDir,
    emptyOutDir: true,
    assetsDir: "assets",
    rolldownOptions: {
      output: {
        codeSplitting: {
          groups: [
            {
              name: "react-vendor",
              test: /[\\/]node_modules[\\/](?:react|react-dom|scheduler)[\\/]/,
            },
          ],
        },
      },
    },
  },
  server: {
    port: 5173,
    proxy: {
      "/api": {
        target: "http://127.0.0.1:9090",
        changeOrigin: true,
      },
      "/healthz": {
        target: "http://127.0.0.1:9090",
        changeOrigin: true,
      },
    },
  },
})
