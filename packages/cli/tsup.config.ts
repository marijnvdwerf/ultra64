import { defineConfig } from "tsup";

export default defineConfig({
  entry: ["src/cli.ts"],
  format: ["esm"],
  target: "node18",
  clean: true,
  bundle: true,
  banner: {
    js: "#!/usr/bin/env node",
  },
  loader: {
    ".fb": "binary",
  },
});
