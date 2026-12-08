/**
 * Empaqueta front/, back/ e index.html dentro de www/ para compilar con Capacitor en Android.
 */

const fs = require("fs");
const path = require("path");

const rootDir = path.resolve(__dirname, "..");
const outDir = path.join(rootDir, "www");

function copyRecursive(src, dest) {
  const stats = fs.statSync(src);
  if (stats.isDirectory()) {
    fs.mkdirSync(dest, { recursive: true });
    for (const entry of fs.readdirSync(src)) {
      copyRecursive(path.join(src, entry), path.join(dest, entry));
    }
  } else {
    fs.copyFileSync(src, dest);
  }
}

fs.rmSync(outDir, { recursive: true, force: true });
fs.mkdirSync(outDir, { recursive: true });

copyRecursive(path.join(rootDir, "index.html"), path.join(outDir, "index.html"));
copyRecursive(path.join(rootDir, "front"), path.join(outDir, "front"));
copyRecursive(path.join(rootDir, "back"), path.join(outDir, "back"));

console.log("Compilación web lista en ./www (front + back) para Android.");
