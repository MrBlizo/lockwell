// Packs the browser extension for each family of browsers:
//
//   Lockwell-extension_<version>.zip          Chrome, Edge, Brave, Opera, Vivaldi
//   Lockwell-extension-firefox_<version>.zip  Firefox
//
//   node scripts/pack-extension.mjs <out-dir> [<folders-dir>]
//
// With <folders-dir>, the two unpacked folders are written there too
// (<folders-dir>/chrome and <folders-dir>/firefox), for signing the Firefox
// add-on with Mozilla (web-ext sign).
//
// The extension folder is shared; only manifest.json differs. Zip entries use
// forward slashes (Firefox's add-on store refuses backslashes). No dependencies.
import { readFileSync, writeFileSync, readdirSync, statSync, mkdirSync } from "node:fs";
import { dirname, join, relative, sep } from "node:path";
import { deflateRawSync } from "node:zlib";
import { fileURLToPath } from "node:url";

const root = join(fileURLToPath(new URL(".", import.meta.url)), "..", "extension");
const out = process.argv[2] || "dist";
mkdirSync(out, { recursive: true });

const base = JSON.parse(readFileSync(join(root, "manifest.json"), "utf8"));

export const FIREFOX_ID = "lockwell@mrblizo.github.io";

/** The Firefox manifest: background scripts instead of a service worker, an add-on id instead of a key. */
export function firefoxManifest(m) {
  const f = structuredClone(m);
  delete f.key;
  delete f.minimum_chrome_version;
  f.background = { scripts: [m.background.service_worker], type: m.background.type };
  f.browser_specific_settings = {
    gecko: {
      id: FIREFOX_ID,
      // Content scripts in the page's own world ("world": "MAIN") need 128;
      // data_collection_permissions is understood from 140.
      strict_min_version: "140.0",
      data_collection_permissions: { required: ["none"] },
      // Firefox checks here for newer signed versions published on GitHub.
      update_url: "https://github.com/MrBlizo/lockwell/releases/latest/download/firefox-updates.json",
    },
  };
  return f;
}

function files(dir) {
  return readdirSync(dir).flatMap((name) => {
    const p = join(dir, name);
    return statSync(p).isDirectory() ? files(p) : [p];
  });
}

const CRC = new Uint32Array(256).map((_, n) => {
  let c = n;
  for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
  return c >>> 0;
});
const crc32 = (buf) => {
  let c = 0xffffffff;
  for (const b of buf) c = CRC[(c ^ b) & 0xff] ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
};

/** A plain zip (deflate), with a fixed date so the same input gives the same file. */
function zip(entries) {
  const locals = [];
  const central = [];
  let offset = 0;
  for (const { name, data } of entries) {
    const nameBuf = Buffer.from(name, "utf8");
    const packed = deflateRawSync(data, { level: 9 });
    const crc = crc32(data);
    const time = 0, date = (2026 - 1980) << 9 | 1 << 5 | 1;
    const local = Buffer.alloc(30);
    local.writeUInt32LE(0x04034b50, 0);
    local.writeUInt16LE(20, 4);
    local.writeUInt16LE(0x0800, 6); // UTF-8 names
    local.writeUInt16LE(8, 8);
    local.writeUInt16LE(time, 10);
    local.writeUInt16LE(date, 12);
    local.writeUInt32LE(crc, 14);
    local.writeUInt32LE(packed.length, 18);
    local.writeUInt32LE(data.length, 22);
    local.writeUInt16LE(nameBuf.length, 26);
    locals.push(local, nameBuf, packed);
    const c = Buffer.alloc(46);
    c.writeUInt32LE(0x02014b50, 0);
    c.writeUInt16LE(20, 4);
    c.writeUInt16LE(20, 6);
    c.writeUInt16LE(0x0800, 8);
    c.writeUInt16LE(8, 10);
    c.writeUInt16LE(time, 12);
    c.writeUInt16LE(date, 14);
    c.writeUInt32LE(crc, 16);
    c.writeUInt32LE(packed.length, 20);
    c.writeUInt32LE(data.length, 24);
    c.writeUInt16LE(nameBuf.length, 28);
    c.writeUInt32LE(offset, 42);
    central.push(c, nameBuf);
    offset += 30 + nameBuf.length + packed.length;
  }
  const dir = Buffer.concat(central);
  const end = Buffer.alloc(22);
  end.writeUInt32LE(0x06054b50, 0);
  end.writeUInt16LE(entries.length, 8);
  end.writeUInt16LE(entries.length, 10);
  end.writeUInt32LE(dir.length, 12);
  end.writeUInt32LE(offset, 16);
  return Buffer.concat([...locals, dir, end]);
}

function pack(manifest, file, folder) {
  const entries = files(root)
    .map((p) => relative(root, p).split(sep).join("/"))
    .filter((name) => !name.startsWith(".") && !name.endsWith(".md"))
    .sort()
    .map((name) => ({ name, data: name === "manifest.json" ? Buffer.from(JSON.stringify(manifest, null, 2) + "\n") : readFileSync(join(root, name)) }));
  writeFileSync(join(out, file), zip(entries));
  if (folder) {
    for (const { name, data } of entries) {
      mkdirSync(dirname(join(folder, name)), { recursive: true });
      writeFileSync(join(folder, name), data);
    }
  }
  console.log(`${file}: ${entries.length} files`);
}

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
  const folders = process.argv[3];
  pack(base, `Lockwell-extension_${base.version}.zip`, folders && join(folders, "chrome"));
  pack(firefoxManifest(base), `Lockwell-extension-firefox_${base.version}.zip`, folders && join(folders, "firefox"));
}
