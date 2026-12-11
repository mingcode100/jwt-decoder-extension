// 把扩展运行时文件打成 zip（Chrome Web Store 要求 manifest.json 在压缩包根目录）。
// 用法：node tools/pack.mjs
import { readFileSync, writeFileSync, mkdirSync, statSync } from 'node:fs';
import { deflateRawSync } from 'node:zlib';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const manifest = JSON.parse(readFileSync(join(ROOT, 'manifest.json'), 'utf8'));

// 只打运行时需要的文件；测试、工具、截图和开发文档不进包
const FILES = [
  'manifest.json',
  'background.js',
  'jwt.js',
  'popup.html',
  'popup.css',
  'popup.js',
  'icons/icon16.png',
  'icons/icon32.png',
  'icons/icon48.png',
  'icons/icon128.png',
];

const CRC_TABLE = new Uint32Array(256);
for (let i = 0; i < 256; i += 1) {
  let c = i;
  for (let k = 0; k < 8; k += 1) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
  CRC_TABLE[i] = c >>> 0;
}

function crc32(buf) {
  let crc = 0xffffffff;
  for (const byte of buf) crc = CRC_TABLE[(crc ^ byte) & 0xff] ^ (crc >>> 8);
  return (crc ^ 0xffffffff) >>> 0;
}

// Zip 用 DOS 时间格式（1980 起算，秒按 2 秒粒度）
function dosTime(date) {
  return {
    time: (date.getHours() << 11) | (date.getMinutes() << 5) | (date.getSeconds() >> 1),
    date: ((date.getFullYear() - 1980) << 9) | ((date.getMonth() + 1) << 5) | date.getDate(),
  };
}

const parts = [];
const central = [];
let offset = 0;

for (const file of FILES) {
  const path = join(ROOT, file);
  const raw = readFileSync(path);
  const { time, date } = dosTime(statSync(path).mtime);
  const name = Buffer.from(file.replace(/\\/g, '/'), 'utf8');
  const compressed = deflateRawSync(raw);
  const crc = crc32(raw);

  const local = Buffer.alloc(30);
  local.writeUInt32LE(0x04034b50, 0);
  local.writeUInt16LE(20, 4);       // 解压所需版本
  local.writeUInt16LE(0x0800, 6);   // UTF-8 文件名
  local.writeUInt16LE(8, 8);        // deflate
  local.writeUInt16LE(time, 10);
  local.writeUInt16LE(date, 12);
  local.writeUInt32LE(crc, 14);
  local.writeUInt32LE(compressed.length, 18);
  local.writeUInt32LE(raw.length, 22);
  local.writeUInt16LE(name.length, 26);
  local.writeUInt16LE(0, 28);
  parts.push(local, name, compressed);

  const cd = Buffer.alloc(46);
  cd.writeUInt32LE(0x02014b50, 0);
  cd.writeUInt16LE(20, 4);          // 生成版本
  cd.writeUInt16LE(20, 6);          // 解压所需版本
  cd.writeUInt16LE(0x0800, 8);
  cd.writeUInt16LE(8, 10);
  cd.writeUInt16LE(time, 12);
  cd.writeUInt16LE(date, 14);
  cd.writeUInt32LE(crc, 16);
  cd.writeUInt32LE(compressed.length, 20);
  cd.writeUInt32LE(raw.length, 24);
  cd.writeUInt16LE(name.length, 28);
  cd.writeUInt16LE(0, 30);          // extra
  cd.writeUInt16LE(0, 32);          // comment
  cd.writeUInt16LE(0, 34);          // 磁盘号
  cd.writeUInt16LE(0, 36);          // 内部属性
  cd.writeUInt32LE(0, 38);          // 外部属性
  cd.writeUInt32LE(offset, 42);
  central.push(cd, name);
  offset += local.length + name.length + compressed.length;
}

const cdSize = central.reduce((sum, buf) => sum + buf.length, 0);
const eocd = Buffer.alloc(22);
eocd.writeUInt32LE(0x06054b50, 0);
eocd.writeUInt16LE(0, 4);
eocd.writeUInt16LE(0, 6);
eocd.writeUInt16LE(FILES.length, 8);
eocd.writeUInt16LE(FILES.length, 10);
eocd.writeUInt32LE(cdSize, 12);
eocd.writeUInt32LE(offset, 16);
eocd.writeUInt16LE(0, 20);

mkdirSync(join(ROOT, 'dist'), { recursive: true });
const out = join(ROOT, 'dist', `jwt-decoder-${manifest.version}.zip`);
writeFileSync(out, Buffer.concat([...parts, ...central, eocd]));
console.log(`打包完成：${out}（${FILES.length} 个文件，${(statSync(out).size / 1024).toFixed(1)} KB）`);
for (const file of FILES) console.log(`  ${file}`);
