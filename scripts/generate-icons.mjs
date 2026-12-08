/**
 * Generates crisp PNG shield icons for SessionGuard (16, 32, 48, 128)
 * using pure Node.js zlib/CRC32 (zero external native dependencies).
 */
import { deflateSync } from 'zlib';
import { mkdirSync, writeFileSync } from 'fs';
import { resolve, dirname } from 'path';
import { fileURLToPath } from 'url';

const __dirname = dirname(fileURLToPath(import.meta.url));
const iconsDir = resolve(__dirname, '../public/icons');
mkdirSync(iconsDir, { recursive: true });

function crc32(buf) {
  let c = 0xffffffff;
  for (let i = 0; i < buf.length; i++) {
    c ^= buf[i];
    for (let k = 0; k < 8; k++) {
      c = (c >>> 1) ^ (c & 1 ? 0xedb88320 : 0);
    }
  }
  return (c ^ 0xffffffff) >>> 0;
}

function pngChunk(type, data) {
  const len = Buffer.alloc(4);
  len.writeUInt32BE(data.length, 0);
  const typeBuf = Buffer.from(type, 'ascii');
  const crcBuf = Buffer.alloc(4);
  crcBuf.writeUInt32BE(crc32(Buffer.concat([typeBuf, data])), 0);
  return Buffer.concat([len, typeBuf, data, crcBuf]);
}

function encodePNG(width, height, rgba) {
  const raw = Buffer.alloc(height * (1 + width * 4));
  for (let y = 0; y < height; y++) {
    const rowStart = y * (1 + width * 4);
    raw[rowStart] = 0; // filter: None
    rgba.copy(raw, rowStart + 1, y * width * 4, (y + 1) * width * 4);
  }
  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(width, 0);
  ihdr.writeUInt32BE(height, 4);
  ihdr[8] = 8; // bit depth
  ihdr[9] = 6; // RGBA
  ihdr[10] = 0;
  ihdr[11] = 0;
  ihdr[12] = 0;

  return Buffer.concat([
    Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]),
    pngChunk('IHDR', ihdr),
    pngChunk('IDAT', deflateSync(raw, { level: 9 })),
    pngChunk('IEND', Buffer.alloc(0)),
  ]);
}

function insideShield(nx, ny) {
  // Normalized coordinates [-1, 1]
  // Shield top: y = -0.82, shoulders at x = +-0.74, y = -0.58
  // Sides taper slightly to y = 0.15 (x = +-0.66), then curve down to point (0, 0.88)
  const ax = Math.abs(nx);
  if (ny < -0.82 || ny > 0.88) return false;
  if (ny < -0.58) {
    // Top arch: from (0, -0.82) to (0.74, -0.58)
    const t = (ny - -0.82) / (-0.58 - -0.82);
    const maxW = 0.74 * Math.pow(t, 0.75);
    return ax <= maxW + 0.15 * (1 - t);
  }
  if (ny <= 0.12) {
    const t = (ny - -0.58) / (0.12 - -0.58);
    const maxW = 0.74 - 0.1 * t;
    return ax <= maxW;
  }
  const t = (ny - 0.12) / (0.88 - 0.12);
  const maxW = 0.64 * (1 - Math.pow(t, 1.35));
  return ax <= maxW;
}

function insideInnerShield(nx, ny) {
  return insideShield(nx * 1.24, ny * 1.22);
}

function insideKeyholeOrCheck(nx, ny) {
  // Crisp security checkmark inside shield
  // Segment 1: (-0.25, 0.02) -> (-0.06, 0.22)
  // Segment 2: (-0.06, 0.22) -> (0.30, -0.18)
  const distToSeg = (px, py, x1, y1, x2, y2) => {
    const dx = x2 - x1;
    const dy = y2 - y1;
    const len2 = dx * dx + dy * dy;
    let t = ((px - x1) * dx + (py - y1) * dy) / len2;
    t = Math.max(0, Math.min(1, t));
    const cx = x1 + t * dx;
    const cy = y1 + t * dy;
    return Math.hypot(px - cx, py - cy);
  };
  const d1 = distToSeg(nx, ny, -0.24, 0.03, -0.05, 0.23);
  const d2 = distToSeg(nx, ny, -0.05, 0.23, 0.29, -0.17);
  return Math.min(d1, d2) < 0.085;
}

for (const size of [16, 32, 48, 128]) {
  const buf = Buffer.alloc(size * size * 4);
  for (let y = 0; y < size; y++) {
    for (let x = 0; x < size; x++) {
      // 2x2 supersampling for anti-aliased crisp edges
      let rSum = 0, gSum = 0, bSum = 0, aSum = 0;
      const samples = 4;
      for (let sy = 0; sy < 2; sy++) {
        for (let sx = 0; sx < 2; sx++) {
          const px = x + (sx + 0.5) / 2;
          const py = y + (sy + 0.5) / 2;
          const nx = (px / size) * 2 - 1;
          const ny = (py / size) * 2 - 1;

          let r = 0, g = 0, b = 0, a = 0;
          if (insideShield(nx, ny)) {
            a = 255;
            if (insideKeyholeOrCheck(nx, ny)) {
              // Emerald / cyan security check
              r = 52; g = 211; b = 153;
            } else if (insideInnerShield(nx, ny)) {
              // Deep SOC charcoal-navy fill
              const grad = (ny + 1) / 2;
              r = Math.round(13 + grad * 10);
              g = Math.round(23 + grad * 15);
              b = Math.round(48 + grad * 28);
            } else {
              // Electric deep-blue shield rim
              const grad = (nx + 1) / 2;
              r = Math.round(37 + grad * 22);
              g = Math.round(99 + grad * 65);
              b = Math.round(235 + grad * 20);
            }
          }
          rSum += r; gSum += g; bSum += b; aSum += a;
        }
      }
      const idx = (y * size + x) * 4;
      buf[idx] = Math.round(rSum / samples);
      buf[idx + 1] = Math.round(gSum / samples);
      buf[idx + 2] = Math.round(bSum / samples);
      buf[idx + 3] = Math.round(aSum / samples);
    }
  }
  const out = encodePNG(size, size, buf);
  writeFileSync(resolve(iconsDir, `icon${size}.png`), out);
}
console.log('Generated SessionGuard PNG icons.');
