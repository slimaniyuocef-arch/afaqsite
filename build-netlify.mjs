// Copy the static files to public/, the folder Netlify publishes.
import { cpSync, mkdirSync, rmSync } from "node:fs";

const files = ["index.html", "styles.css", "script.js", "gallery.json"];

rmSync("public", { recursive: true, force: true });
mkdirSync("public", { recursive: true });
for (const file of files) cpSync(file, "public/" + file);
cpSync("assets", "public/assets", { recursive: true });
console.log("public/ is ready");
