// Cau hinh Vite cho bo e2e: dung cau hinh cua frontend, them cho phep doc node_modules that.
// Trong worktree, frontend/node_modules la lien ket tuong trung toi cay khac => Vite tra 403 cho font (@fs/...). Cay chinh khong bi.
import fs from "node:fs";
import path from "node:path";
import { createRequire } from "node:module";
import { pathToFileURL, fileURLToPath } from "node:url";
const here = path.dirname(fileURLToPath(import.meta.url));
const fe = path.resolve(here, "../../frontend");
const req = createRequire(path.join(fe, "package.json"));
const { mergeConfig } = await import(pathToFileURL(req.resolve("vite")).href);
const base = (await import(pathToFileURL(path.join(fe, "vite.config.ts")).href)).default;
const nm = fs.realpathSync(path.join(fe, "node_modules"));
export default mergeConfig(base, { root: fe, server: { fs: { allow: [fe, path.dirname(nm), nm] } } });
