import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

export default defineConfig({
  plugins: [react()],
  server: {
    port: 5173,
    // Chỉ dùng backend Go: /api-go chuyển sang cổng 4001.
    proxy: {
      "/api-go": { target: "http://localhost:4001", changeOrigin: true, rewrite: (p) => p.replace(/^\/api-go/, "/api") },
    },
  },
  build: {
    // Tách thư viện ít đổi ra chunk riêng để trình duyệt cache được qua các lần triển khai.
    rollupOptions: {
      output: {
        manualChunks: {
          crypto: ["@noble/curves/ed25519", "@noble/hashes/sha3"],
          react: ["react", "react-dom", "react-router-dom"],
          query: ["@tanstack/react-query"],
          qr: ["qrcode"],
        },
      },
    },
  },
});
