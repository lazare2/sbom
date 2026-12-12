import base from "./vite.config.ts";
export default {
  ...base,
  server: {
    ...base.server,
    port: 5190,
    proxy: {
      "^/api/": { target: "http://127.0.0.1:3310", changeOrigin: false },
      "^/health(/|$)": { target: "http://127.0.0.1:3310", changeOrigin: false },
    },
  },
};
