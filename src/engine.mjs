/**
 * SeedMask Core Engine (`seedmask_engine.mjs`)
 * 100% offline, zero-dependency deterministic format-preserving PII anonymizer for:
 *   1. PostgreSQL `COPY table (cols...) FROM stdin; ... \.` dumps (preserving `\N` & tab/backslash escapes)
 *   2. SQL `INSERT INTO table (...) VALUES (...), (...);` statements (ANSI `''` & MySQL `\'` quote-safe lexer)
 *   3. RFC 4180 `.csv` (quoted commas, newlines, doubled `""` quotes)
 *   4. `.jsonl` (NDJSON) & `.json` nested objects/arrays
 *
 * Guarantees:
 *   - Ephemeral HMAC-SHA256 deterministic token mapping (cross-table FOREIGN KEY & UNIQUE index safe)
 *   - ISO/IEC 7812 Luhn Mod-10 valid 16-digit synthetic test cards (`400000...`)
 *   - GB 11643-1999 (ISO 7064 Mod 11-2) checksum-valid 18-digit Chinese Resident IDs
 *   - Synthetic `138`/`139` CN mobile & NANP/E.164 `+1-415-555-01xx` phones
 *   - RFC 2606 `@example.test` emails & RFC 5737 `203.0.113.x` documentation IPv4s
 *   - Redacted `EXAMPLE`-tagged secret tokens & JWTs
 *   - Zero-plaintext irreversible Audit Certificate & Column Summary
 */

// ---------------------------------------------------------------------------
// 1. Pure-JS RFC 6234 SHA-256 & RFC 2104 HMAC-SHA256 (Browser + Node Sync)
// ---------------------------------------------------------------------------

const SHA256_K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);

const UTF8_ENCODER = new TextEncoder();

function toUtf8Bytes(input) {
  if (input instanceof Uint8Array) return input;
  return UTF8_ENCODER.encode(String(input ?? ''));
}

function bytesToHex(bytes) {
  let out = '';
  for (let i = 0; i < bytes.length; i += 1) {
    out += bytes[i].toString(16).padStart(2, '0');
  }
  return out;
}

export function sha256Bytes(input) {
  const msg = toUtf8Bytes(input);
  const len = msg.length;
  const bitLen = len * 8;
  const padLen = ((len + 9 + 63) & ~63);
  const block = new Uint8Array(padLen);
  block.set(msg, 0);
  block[len] = 0x80;
  const view = new DataView(block.buffer);
  view.setUint32(padLen - 8, Math.floor(bitLen / 0x100000000), false);
  view.setUint32(padLen - 4, bitLen >>> 0, false);

  let h0 = 0x6a09e667;
  let h1 = 0xbb67ae85;
  let h2 = 0x3c6ef372;
  let h3 = 0xa54ff53a;
  let h4 = 0x510e527f;
  let h5 = 0x9b05688c;
  let h6 = 0x1f83d9ab;
  let h7 = 0x5be0cd19;

  const w = new Uint32Array(64);

  for (let offset = 0; offset < padLen; offset += 64) {
    for (let i = 0; i < 16; i += 1) {
      w[i] = view.getUint32(offset + i * 4, false);
    }
    for (let i = 16; i < 64; i += 1) {
      const x15 = w[i - 15];
      const s0 = ((x15 >>> 7) | (x15 << 25)) ^ ((x15 >>> 18) | (x15 << 14)) ^ (x15 >>> 3);
      const x2 = w[i - 2];
      const s1 = ((x2 >>> 17) | (x2 << 15)) ^ ((x2 >>> 19) | (x2 << 13)) ^ (x2 >>> 10);
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
    }

    let a = h0;
    let b = h1;
    let c = h2;
    let d = h3;
    let e = h4;
    let f = h5;
    let g = h6;
    let h = h7;

    for (let i = 0; i < 64; i += 1) {
      const S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
      const ch = (e & f) ^ (~e & g);
      const temp1 = (h + S1 + ch + SHA256_K[i] + w[i]) >>> 0;
      const S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const temp2 = (S0 + maj) >>> 0;

      h = g;
      g = f;
      f = e;
      e = (d + temp1) >>> 0;
      d = c;
      c = b;
      b = a;
      a = (temp1 + temp2) >>> 0;
    }

    h0 = (h0 + a) >>> 0;
    h1 = (h1 + b) >>> 0;
    h2 = (h2 + c) >>> 0;
    h3 = (h3 + d) >>> 0;
    h4 = (h4 + e) >>> 0;
    h5 = (h5 + f) >>> 0;
    h6 = (h6 + g) >>> 0;
    h7 = (h7 + h) >>> 0;
  }

  const out = new Uint8Array(32);
  const outView = new DataView(out.buffer);
  outView.setUint32(0, h0, false);
  outView.setUint32(4, h1, false);
  outView.setUint32(8, h2, false);
  outView.setUint32(12, h3, false);
  outView.setUint32(16, h4, false);
  outView.setUint32(20, h5, false);
  outView.setUint32(24, h6, false);
  outView.setUint32(28, h7, false);
  return out;
}

export function sha256Hex(input) {
  return bytesToHex(sha256Bytes(input));
}

export function hmacSha256Bytes(key, message) {
  let keyBytes = toUtf8Bytes(key);
  if (keyBytes.length > 64) {
    keyBytes = sha256Bytes(keyBytes);
  }
  const paddedKey = new Uint8Array(64);
  paddedKey.set(keyBytes, 0);

  const msgBytes = toUtf8Bytes(message);
  const inner = new Uint8Array(64 + msgBytes.length);
  const outer = new Uint8Array(64 + 32);

  for (let i = 0; i < 64; i += 1) {
    inner[i] = paddedKey[i] ^ 0x36;
    outer[i] = paddedKey[i] ^ 0x5c;
  }
  inner.set(msgBytes, 64);
  const innerDigest = sha256Bytes(inner);
  outer.set(innerDigest, 64);
  return sha256Bytes(outer);
}

export function hmacSha256Hex(key, message) {
  return bytesToHex(hmacSha256Bytes(key, message));
}

export function generateEphemeralSalt() {
  const buf = new Uint8Array(16);
  if (globalThis.crypto && typeof globalThis.crypto.getRandomValues === 'function') {
    globalThis.crypto.getRandomValues(buf);
  } else {
    for (let i = 0; i < 16; i += 1) {
      buf[i] = Math.floor(Math.random() * 256);
    }
  }
  return `smk-salt-${bytesToHex(buf)}`;
}

function readU32(bytes, byteOffset) {
  return (
    ((bytes[byteOffset] << 24) |
      (bytes[byteOffset + 1] << 16) |
      (bytes[byteOffset + 2] << 8) |
      bytes[byteOffset + 3]) >>>
    0
  );
}

// ---------------------------------------------------------------------------
// 2. Checksum Standards: ISO/IEC 7812 Luhn & GB 11643-1999 Mod 11-2
// ---------------------------------------------------------------------------

export function computeLuhnCheckDigit(prefixDigits) {
  const clean = String(prefixDigits).replace(/\D/g, '');
  if (!clean.length) throw new Error('Luhn prefix requires at least 1 digit');
  let sum = 0;
  for (let i = clean.length - 1, posFromRight = 0; i >= 0; i -= 1, posFromRight += 1) {
    let digit = clean.charCodeAt(i) - 48;
    if (posFromRight % 2 === 0) {
      digit *= 2;
      if (digit > 9) digit -= 9;
    }
    sum += digit;
  }
  return String((10 - (sum % 10)) % 10);
}

export function isValidLuhn(cardStr) {
  const digits = String(cardStr || '').replace(/[\s-]/g, '');
  if (!/^\d{13,19}$/.test(digits)) return false;
  if (/^(\d)\1+$/.test(digits)) return false;
  const prefix = digits.slice(0, -1);
  const actualCheck = digits.slice(-1);
  return computeLuhnCheckDigit(prefix) === actualCheck;
}

const GB11643_WEIGHTS = [7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2];
const GB11643_CHECK_CHARS = ['1', '0', 'X', '9', '8', '7', '6', '5', '4', '3', '2'];
const VALID_CN_PROVINCES = new Set([
  '11', '12', '13', '14', '15',
  '21', '22', '23',
  '31', '32', '33', '34', '35', '36', '37',
  '41', '42', '43', '44', '45', '46',
  '50', '51', '52', '53', '54',
  '61', '62', '63', '64', '65',
  '71', '81', '82', '83',
]);

const SYNTHETIC_CN_REGIONS = [
  '110101', '110105', '110108', '120101', '310104', '310115',
  '320102', '330106', '350203', '370202', '420111', '440106',
  '440305', '500103', '510107', '610113',
];

function daysInMonth(year, month) {
  if (month < 1 || month > 12) return 0;
  if (month === 2) {
    const leap = (year % 4 === 0 && year % 100 !== 0) || year % 400 === 0;
    return leap ? 29 : 28;
  }
  return [4, 6, 9, 11].includes(month) ? 30 : 31;
}

function isValidCalendarYmd(year, month, day) {
  if (year < 1900 || year > 2029) return false;
  const maxDay = daysInMonth(year, month);
  return maxDay > 0 && day >= 1 && day <= maxDay;
}

export function computeCnIdCheckChar(prefix17) {
  const s = String(prefix17 || '');
  if (!/^\d{17}$/.test(s)) {
    throw new Error('GB 11643-1999 prefix requires exactly 17 digits');
  }
  let sum = 0;
  for (let i = 0; i < 17; i += 1) {
    sum += (s.charCodeAt(i) - 48) * GB11643_WEIGHTS[i];
  }
  return GB11643_CHECK_CHARS[sum % 11];
}

export function isValidCnResidentId(idStr) {
  const s = String(idStr || '').trim();
  if (!/^\d{17}[\dXx]$/.test(s)) return false;
  if (!VALID_CN_PROVINCES.has(s.slice(0, 2))) return false;
  const year = Number(s.slice(6, 10));
  const month = Number(s.slice(10, 12));
  const day = Number(s.slice(12, 14));
  if (!isValidCalendarYmd(year, month, day)) return false;
  if (s.slice(14, 17) === '000') return false;
  return computeCnIdCheckChar(s.slice(0, 17)) === s[17].toUpperCase();
}

// ---------------------------------------------------------------------------
// 3. Deterministic Format-Preserving Synthetic Value Generators
// ---------------------------------------------------------------------------

const EN_FIRST_NAMES = [
  'Maya', 'Liam', 'Elena', 'Noah', 'Clara', 'Julian', 'Hannah', 'Owen',
  'Nora', 'Ethan', 'Iris', 'Caleb', 'Tessa', 'Miles', 'Audrey', 'Leo',
  'Sienna', 'Isaac', 'junia', 'Felix', 'Vera', 'Simon', 'Lydia', 'Adrian',
  'hazel', 'Gavin', 'Elise', 'Victor', 'Nina', 'Colin', 'Margot', 'elliot',
].map((n) => n[0].toUpperCase() + n.slice(1));

const EN_LAST_NAMES = [
  'Chen', 'Patel', 'Mercer', 'Navarro', 'Lindqvist', 'bennett', 'Kowalski', 'okafor',
  'Sato', 'Moreau', 'Keane', 'Vance', 'alvarez', 'hollis', 'Richter', 'Park',
  'Bauer', 'Sinclair', 'Takahashi', 'Delgado', 'foster', 'Kerr', 'Mendes', 'choi',
  'brandt', 'solis', 'harper', 'ellis', 'quinn', 'reid', 'walsh', 'brooks',
].map((n) => n[0].toUpperCase() + n.slice(1));

const ZH_SURNAMES = [
  '陈', '林', '周', '沈', '陆', '顾', '许', '宋',
  '郑', '谢', '韩', '唐', '冯', '程', '傅', '梁',
  '温', '苏', '叶', '吕', '丁', '魏', '蒋', '江',
  '贺', '秦', '方', '夏', '钟', '孟', '白', '黎',
];

const ZH_GIVEN_A = [
  '思', '知', '明', '清', '景', '星', '嘉', '予',
  '书', '语', '泽', '怀', '远', '文', '欣', '安',
];

const ZH_GIVEN_B = [
  '远', '夏', '轩', '禾', '行', '河', '宁', '安',
  '言', '桐', '川', '瑾', '航', '然', '悦', '辰',
];

const EN_STREETS = [
  'Evergreen Example Terrace', ' Cedar Staging Way', 'Harbor Sandbox Ave', 'Maple Validation Rd',
  'Summit Fixture Blvd', 'Oakwood Test Lane', 'Beacon Synthetic Ct', 'Willow Mock Pkwy',
].map((s) => s.trim());

const ZH_DISTRICTS = [
  '上海市浦东新区示例大道', '北京市海淀区测试中路', '深圳市南山区沙盒科技路', '杭州市西湖区脱敏示范街',
  '成都市高新区演练南路', '广州市天河区样本东路', '南京市建邺区基准大道', '苏州市工业园区模拟北街',
];

export function synthesizeEmail(rawEmail, salt, emailDomain = 'example.test') {
  const canonical = String(rawEmail).trim().toLowerCase();
  const digest = hmacSha256Bytes(salt, `email:${canonical}`);
  const first = EN_FIRST_NAMES[digest[0] % EN_FIRST_NAMES.length].toLowerCase();
  const last = EN_LAST_NAMES[digest[1] % EN_LAST_NAMES.length].toLowerCase();
  const tag = bytesToHex(digest.subarray(2, 5));
  const safeDomain = String(emailDomain || 'example.test').replace(/^@+/, '');
  return `${first}.${last}.${tag}@${safeDomain}`;
}

export function synthesizePaymentCard(rawCard, salt) {
  const trimmed = String(rawCard).trim();
  const digitsOnly = trimmed.replace(/\D/g, '');
  const targetLen = digitsOnly.length >= 13 && digitsOnly.length <= 19 ? digitsOnly.length : 16;
  const digest = hmacSha256Bytes(salt, `card:${digitsOnly}`);

  // Use Visa safe test BIN 400000 + deterministic middle digits + exact Luhn check digit
  const bin = '400000';
  const middleLen = targetLen - bin.length - 1;
  let middle = '';
  for (let i = 0; i < middleLen; i += 1) {
    middle += String(digest[i % digest.length] % 10);
  }
  const prefix = bin + middle;
  const fullDigits = prefix + computeLuhnCheckDigit(prefix);

  // Preserve original grouping separators (- or space) when 16 digits
  if (targetLen === 16 && /^\d{4}-\d{4}-\d{4}-\d{4}$/.test(trimmed)) {
    return `${fullDigits.slice(0, 4)}-${fullDigits.slice(4, 8)}-${fullDigits.slice(8, 12)}-${fullDigits.slice(12, 16)}`;
  }
  if (targetLen === 16 && /^\d{4}\s\d{4}\s\d{4}\s\d{4}$/.test(trimmed)) {
    return `${fullDigits.slice(0, 4)} ${fullDigits.slice(4, 8)} ${fullDigits.slice(8, 12)} ${fullDigits.slice(12, 16)}`;
  }
  return fullDigits;
}

export function synthesizeCnResidentId(rawId, salt) {
  const canonical = String(rawId).trim().toUpperCase();
  const digest = hmacSha256Bytes(salt, `cn_id:${canonical}`);
  const u0 = readU32(digest, 0);
  const u1 = readU32(digest, 4);
  const u2 = readU32(digest, 8);

  const region = SYNTHETIC_CN_REGIONS[u0 % SYNTHETIC_CN_REGIONS.length];
  const year = 1968 + (u1 % 34); // 1968..2001
  const month = 1 + ((u1 >>> 8) % 12);
  const day = 1 + ((u1 >>> 16) % 28);
  const seq = 101 + (u2 % 898); // 101..998 (never 000)

  const prefix17 =
    region +
    String(year).padStart(4, '0') +
    String(month).padStart(2, '0') +
    String(day).padStart(2, '0') +
    String(seq).padStart(3, '0');

  return prefix17 + computeCnIdCheckChar(prefix17);
}

export function synthesizePhone(rawPhone, salt) {
  const trimmed = String(rawPhone).trim();
  const digits = trimmed.replace(/\D/g, '');
  const digest = hmacSha256Bytes(salt, `phone:${digits}`);
  const u0 = readU32(digest, 0);
  const u1 = readU32(digest, 4);

  // Chinese 11-digit mobile (with or without +86)
  const cnMatch = trimmed.match(/^(\+?86[-\s]?)?(1[3-9]\d)([-\s]?)(\d{4})([-\s]?)(\d{4})$/);
  if (cnMatch) {
    const prefix = u0 % 2 === 0 ? '138' : '139';
    const mid4 = String(1000 + (u0 % 9000));
    const tail4 = String(1000 + (u1 % 9000));
    const cc = cnMatch[1] || '';
    const sep1 = cnMatch[3] || '';
    const sep2 = cnMatch[5] || '';
    return `${cc}${prefix}${sep1}${mid4}${sep2}${tail4}`;
  }

  // International / US NANP safe fictional 555-0100..555-0199 range
  const last2 = String(u0 % 100).padStart(2, '0');
  const areaChoices = ['415', '206', '312', '617', '512', '212'];
  const area = areaChoices[u1 % areaChoices.length];
  if (trimmed.startsWith('+')) {
    return `+1-${area}-555-01${last2}`;
  }
  if (/^\(\d{3}\)\s*\d{3}-\d{4}$/.test(trimmed)) {
    return `(${area}) 555-01${last2}`;
  }
  return `${area}-555-01${last2}`;
}

export function synthesizeIpAddress(rawIp, salt) {
  const trimmed = String(rawIp).trim().toLowerCase();
  const digest = hmacSha256Bytes(salt, `ip:${trimmed}`);
  if (trimmed.includes(':')) {
    // RFC 3849 IPv6 documentation prefix 2001:db8::/32
    const g1 = bytesToHex(digest.subarray(0, 2));
    const g2 = bytesToHex(digest.subarray(2, 4));
    const g3 = bytesToHex(digest.subarray(4, 6));
    return `2001:db8:5eed:${g1}::${g2}:${g3}`;
  }
  // RFC 5737 TEST-NET-3 203.0.113.1 .. 203.0.113.254
  const hostOctet = 1 + (digest[0] % 254);
  return `203.0.113.${hostOctet}`;
}

export function synthesizeSecretToken(rawSecret, salt) {
  const trimmed = String(rawSecret).trim();
  const digestHex = hmacSha256Hex(salt, `secret:${trimmed}`).slice(0, 12);
  if (/^Bearer\s+/i.test(trimmed)) {
    return `Bearer smk_EXAMPLE_REDACTED_${digestHex}`;
  }
  if (/^eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/.test(trimmed)) {
    return `eyJhbGciOiJub25lIn0.eyJEXAMPLEIjoi${digestHex}In0.REDACTED_EXAMPLE`;
  }
  return `smk_test_EXAMPLE_REDACTED_${digestHex}`;
}

export function synthesizePersonName(rawName, salt, columnHint = '') {
  const trimmed = String(rawName).trim();
  if (!trimmed) return trimmed;
  const digest = hmacSha256Bytes(salt, `name:${trimmed.toLowerCase()}`);

  // CJK name detection
  if (/[\u4e00-\u9fff]/.test(trimmed)) {
    const surname = ZH_SURNAMES[digest[0] % ZH_SURNAMES.length];
    const g1 = ZH_GIVEN_A[digest[1] % ZH_GIVEN_A.length];
    const g2 = ZH_GIVEN_B[digest[2] % ZH_GIVEN_B.length];
    return trimmed.length <= 2 ? `${surname}${g1}` : `${surname}${g1}${g2}`;
  }

  const colLower = String(columnHint || '').toLowerCase();
  const first = EN_FIRST_NAMES[digest[0] % EN_FIRST_NAMES.length];
  const last = EN_LAST_NAMES[digest[1] % EN_LAST_NAMES.length];

  if (colLower === 'first_name' || colLower === 'firstname' || colLower === 'given_name') {
    return first;
  }
  if (colLower === 'last_name' || colLower === 'lastname' || colLower === 'surname' || colLower === 'family_name') {
    return last;
  }
  if (!/\s/.test(trimmed)) {
    return `${first}${last}`;
  }
  return `${first} ${last}`;
}

export function synthesizeBirthDate(rawDob, salt) {
  const trimmed = String(rawDob).trim();
  const m = trimmed.match(/^(\d{4})-(\d{2})-(\d{2})(.*)$/);
  if (!m) return trimmed;
  const origYear = Number(m[1]);
  const suffix = m[4] || '';
  const digest = hmacSha256Bytes(salt, `dob:${trimmed}`);
  const safeYear = origYear >= 1920 && origYear <= 2020 ? origYear : 1990;
  const month = 1 + (digest[0] % 12);
  let day = 1 + (digest[1] % 28);
  if (month === Number(m[2]) && day === Number(m[3])) {
    day = (day % 28) + 1;
  }
  return `${String(safeYear).padStart(4, '0')}-${String(month).padStart(2, '0')}-${String(day).padStart(2, '0')}${suffix}`;
}

export function synthesizeStreetAddress(rawAddr, salt) {
  const trimmed = String(rawAddr).trim();
  if (!trimmed) return trimmed;
  const digest = hmacSha256Bytes(salt, `addr:${trimmed.toLowerCase()}`);
  const bldg = 100 + ((readU32(digest, 0)) % 890);
  const suite = 101 + ((readU32(digest, 4)) % 790);
  if (/[\u4e00-\u9fff]/.test(trimmed)) {
    const road = ZH_DISTRICTS[digest[0] % ZH_DISTRICTS.length];
    return `${road} ${bldg} 号 ${suite} 室`;
  }
  const street = EN_STREETS[digest[0] % EN_STREETS.length];
  return `${bldg} ${street}, Suite ${suite}`;
}

// ---------------------------------------------------------------------------
// 4. Column Heuristics & Value-Level / Inline PII Classifier
// ---------------------------------------------------------------------------

const NON_PERSON_NAME_PREFIXES =
  /(?:^|_)(?:table|file|product|company|org|organization|tenant|team|role|group|event|plan|tier|sku|item|package|pkg|module|repo|branch|tag|bucket|host|domain|server|cluster|db|database|schema|column|metric|queue|topic|job|task|app|service|project|category|brand|bank|city|country|state|region|street|folder|dir|path|class|method|status|type|code|display_type|key)(?:_name|name)$/i;

const PERSON_NAME_COL_RE =
  /^(?:name|full_name|fullname|first_name|firstname|given_name|last_name|lastname|surname|family_name|real_name|realname|user_name_real|customer_name|client_name|passenger_name|patient_name|employee_name|contact_name|recipient_name|holder_name|cardholder_name|beneficiary_name|applicant_name|姓名|真实姓名|客户姓名|联系人|收件人|持卡人)$/i;

const EMAIL_COL_RE = /(?:^|_)(?:email|e_mail|mail|user_email|customer_email|contact_email|billing_email|邮箱|电子邮箱)(?:$|_)/i;
const PHONE_COL_RE = /(?:^|_)(?:phone|mobile|tel|telephone|cellphone|phone_number|mobile_number|msisdn|contact_phone|手机|手机号|电话|联系电话)(?:$|_)/i;
const CN_ID_COL_RE = /(?:^|_)(?:id_card|idcard|cn_id|resident_id|national_id|identity_no|cert_no|id_number|citizen_id|身份证|身份证号|证件号)(?:$|_)/i;
const CARD_COL_RE = /(?:^|_)(?:card_number|card_no|credit_card|debit_card|pan|pan_number|payment_card|银行卡|银行卡号|信用卡号)(?:$|_)/i;
const IP_COL_RE = /^(?:ip|ip_address|client_ip|remote_ip|source_ip|login_ip|last_login_ip|request_ip|ipv4|ipv6|客户端ip|登录ip)$/i;
const DOB_COL_RE = /^(?:dob|birth_date|birthdate|birthday|date_of_birth|born_on|出生日期|生日)$/i;
const ADDR_COL_RE = /^(?:address|street_address|home_address|shipping_address|billing_address|mailing_address|residential_address|详细地址|家庭住址|收货地址|联系地址)$/i;
const SECRET_COL_RE = /(?:^|_)(?:api_key|apikey|secret_key|access_token|refresh_token|auth_token|bearer_token|webhook_secret|jwt|jwt_token|authorization)(?:$|_)/i;

const EMAIL_EXACT_RE = /^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,24}$/;
const CN_MOBILE_EXACT_RE = /^(?:\+?86[-\s]?)?1[3-9]\d[-\s]?\d{4}[-\s]?\d{4}$/;
const INTL_PHONE_EXACT_RE = /^(?:\+\d{1,3}[-\s]?)?(?:\(\d{3}\)|\d{3})[-\s]\d{3,4}[-\s]\d{4}$/;
const IPV4_EXACT_RE = /^(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/;
const JWT_EXACT_RE = /^eyJ[A-Za-z0-9_-]{4,}\.eyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}$/;
const API_KEY_EXACT_RE =
  /^(?:Bearer\s+\S{12,}|(?:sk_live_|sk_test_|sk-proj-|rk_live_|rk_test_|ghp_|gho_|ghs_|github_pat_|xoxb-|xoxp-|AKIA)[A-Za-z0-9_-]{12,})$/;

function isRoutableIpv6(str) {
  const s = String(str || '').trim().toLowerCase();
  if (s === '::1' || s === '::' || s.startsWith('fe80:')) return false;
  if (/^(?:[0-9a-f]{1,4}:){7}[0-9a-f]{1,4}$/.test(s)) return true;
  if (!s.includes('::') || s.indexOf('::') !== s.lastIndexOf('::')) return false;
  const [left, right] = s.split('::');
  const leftParts = left ? left.split(':') : [];
  const rightParts = right ? right.split(':') : [];
  if (leftParts.length + rightParts.length > 7) return false;
  return [...leftParts, ...rightParts].every((g) => /^[0-9a-f]{1,4}$/.test(g));
}

function isLoopbackOrZeroIpv4(ip) {
  return ip === '127.0.0.1' || ip === '0.0.0.0' || ip === '255.255.255.255';
}

export function isSafeEmailDomain(email) {
  const at = String(email || '').lastIndexOf('@');
  if (at === -1) return false;
  const dom = email.slice(at + 1).toLowerCase();
  return (
    dom === 'example.com' ||
    dom === 'example.org' ||
    dom === 'example.net' ||
    dom.endsWith('.example') ||
    dom.endsWith('.test') ||
    dom.endsWith('.invalid') ||
    dom.endsWith('.localhost')
  );
}

export function isRfc5737Ipv4(ip) {
  return (
    /^192\.0\.2\.\d{1,3}$/.test(ip) ||
    /^198\.51\.100\.\d{1,3}$/.test(ip) ||
    /^203\.0\.113\.\d{1,3}$/.test(ip)
  );
}

function classifyColumnHint(colName) {
  const leaf = String(colName || '').split('.').pop().trim();
  if (!leaf) return null;
  if (EMAIL_COL_RE.test(leaf)) return 'email';
  if (CN_ID_COL_RE.test(leaf)) return 'cn_resident_id';
  if (CARD_COL_RE.test(leaf)) return 'payment_card';
  if (PHONE_COL_RE.test(leaf)) return 'phone';
  if (IP_COL_RE.test(leaf)) return 'ip_address';
  if (SECRET_COL_RE.test(leaf)) return 'secret_token';
  if (DOB_COL_RE.test(leaf)) return 'birth_date';
  if (ADDR_COL_RE.test(leaf)) return 'street_address';
  if (!NON_PERSON_NAME_PREFIXES.test(leaf) && PERSON_NAME_COL_RE.test(leaf)) return 'person_name';
  return null;
}

function createAuditTracker(salt, emailDomain) {
  const categories = {
    email: 0,
    phone: 0,
    cn_resident_id: 0,
    payment_card: 0,
    ip_address: 0,
    secret_token: 0,
    person_name: 0,
    birth_date: 0,
    street_address: 0,
  };
  const uniqueCommitments = new Set();
  const columnMap = new Map();

  function recordReplacement({ table, column, category, canonicalInput, syntheticOutput }) {
    categories[category] = (categories[category] || 0) + 1;
    const commitment = hmacSha256Hex(salt, `commit:${category}:${canonicalInput}`);
    uniqueCommitments.add(commitment);

    const key = `${table || 'dataset'}::${column || 'field'}::${category}`;
    let entry = columnMap.get(key);
    if (!entry) {
      entry = {
        table: table || 'dataset',
        column: column || 'field',
        category,
        scrubbedCount: 0,
        uniqueSet: new Set(),
        sampleSyntheticValue: syntheticOutput,
      };
      columnMap.set(key, entry);
    }
    entry.scrubbedCount += 1;
    entry.uniqueSet.add(commitment);
  }

  return {
    salt,
    emailDomain,
    categories,
    uniqueCommitments,
    columnMap,
    recordReplacement,
  };
}

function scrubInlineTextPii(str, { table, column, tracker }) {
  let changed = false;
  let out = str;

  // 1. JWTs & API keys / Bearer tokens
  out = out.replace(
    /\b(?:Bearer\s+[A-Za-z0-9._~+/=-]{14,}|eyJ[A-Za-z0-9_-]{4,}\.eyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}|(?:sk_live_|sk_test_|sk-proj-|rk_live_|rk_test_|ghp_|gho_|ghs_|github_pat_|xoxb-|xoxp-|AKIA)[A-Za-z0-9_-]{12,})\b/g,
    (m) => {
      if (/REDACTED_EXAMPLE/.test(m)) return m;
      const syn = synthesizeSecretToken(m, tracker.salt);
      tracker.recordReplacement({
        table,
        column,
        category: 'secret_token',
        canonicalInput: m,
        syntheticOutput: syn,
      });
      changed = true;
      return syn;
    }
  );

  // 2. Emails
  out = out.replace(/\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,24}\b/g, (m) => {
    const syn = synthesizeEmail(m, tracker.salt, tracker.emailDomain);
    tracker.recordReplacement({
      table,
      column,
      category: 'email',
      canonicalInput: m.toLowerCase(),
      syntheticOutput: syn,
    });
    changed = true;
    return syn;
  });

  // 3. 18-digit GB 11643-1999 Chinese Resident IDs (must run BEFORE payment cards!)
  out = out.replace(/(?<![\dA-Za-z])\d{17}[\dXx](?![\dA-Za-z])/g, (m) => {
    if (!isValidCnResidentId(m)) return m;
    const syn = synthesizeCnResidentId(m, tracker.salt);
    tracker.recordReplacement({
      table,
      column,
      category: 'cn_resident_id',
      canonicalInput: m.toUpperCase(),
      syntheticOutput: syn,
    });
    changed = true;
    return syn;
  });

  // 4. Luhn-valid 13..19 digit Payment Cards
  out = out.replace(/(?<!\d)(?:[3456]\d{3}[-\s]\d{4}[-\s]\d{4}[-\s]\d{4}|[3456]\d{12,18})(?!\d)/g, (m) => {
    if (!isValidLuhn(m)) return m;
    const syn = synthesizePaymentCard(m, tracker.salt);
    tracker.recordReplacement({
      table,
      column,
      category: 'payment_card',
      canonicalInput: m.replace(/\D/g, ''),
      syntheticOutput: syn,
    });
    changed = true;
    return syn;
  });

  // 5. CN Mobile & E.164 Phones
  out = out.replace(/(?<!\d)(?:\+?86[-\s]?)?1[3-9]\d[-\s]?\d{4}[-\s]?\d{4}(?!\d)/g, (m) => {
    const syn = synthesizePhone(m, tracker.salt);
    tracker.recordReplacement({
      table,
      column,
      category: 'phone',
      canonicalInput: m.replace(/\D/g, ''),
      syntheticOutput: syn,
    });
    changed = true;
    return syn;
  });

  // 6. IPv4 addresses
  out = out.replace(
    /(?<![\d.])(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}(?![\d.])/g,
    (m) => {
      if (isLoopbackOrZeroIpv4(m)) return m;
      const syn = synthesizeIpAddress(m, tracker.salt);
      tracker.recordReplacement({
        table,
        column,
        category: 'ip_address',
        canonicalInput: m,
        syntheticOutput: syn,
      });
      changed = true;
      return syn;
    }
  );

  return { changed, value: out };
}

function anonymizeScalarString(rawStr, { table = 'dataset', column = '', tracker }) {
  if (typeof rawStr !== 'string') return { changed: false, value: rawStr };
  const trimmed = rawStr.trim();
  if (!trimmed) return { changed: false, value: rawStr };

  // Check if string is embedded JSON object/array (e.g., PostgreSQL jsonb column or CSV JSON payload)
  if (
    (trimmed.startsWith('{') && trimmed.endsWith('}')) ||
    (trimmed.startsWith('[') && trimmed.endsWith(']'))
  ) {
    try {
      const parsed = JSON.parse(trimmed);
      if (parsed && typeof parsed === 'object') {
        const res = anonymizeJsonNode(parsed, { table, pathPrefix: column, tracker });
        if (res.changed) {
          return { changed: true, value: JSON.stringify(res.value) };
        }
        return { changed: false, value: rawStr };
      }
    } catch {
      // Fall through to normal string scrubbing
    }
  }

  const colHint = classifyColumnHint(column);

  // Exact value detectors (high precision regardless of column name)
  if (JWT_EXACT_RE.test(trimmed) || API_KEY_EXACT_RE.test(trimmed) || (colHint === 'secret_token' && trimmed.length >= 8)) {
    const syn = synthesizeSecretToken(trimmed, tracker.salt);
    tracker.recordReplacement({
      table,
      column,
      category: 'secret_token',
      canonicalInput: trimmed,
      syntheticOutput: syn,
    });
    return { changed: true, value: syn };
  }

  if (EMAIL_EXACT_RE.test(trimmed)) {
    const syn = synthesizeEmail(trimmed, tracker.salt, tracker.emailDomain);
    tracker.recordReplacement({
      table,
      column,
      category: 'email',
      canonicalInput: trimmed.toLowerCase(),
      syntheticOutput: syn,
    });
    return { changed: true, value: syn };
  }

  if (isValidCnResidentId(trimmed) || (colHint === 'cn_resident_id' && /^\d{17}[\dXx]$/.test(trimmed))) {
    const syn = synthesizeCnResidentId(trimmed, tracker.salt);
    tracker.recordReplacement({
      table,
      column,
      category: 'cn_resident_id',
      canonicalInput: trimmed.toUpperCase(),
      syntheticOutput: syn,
    });
    return { changed: true, value: syn };
  }

  const cardDigits = trimmed.replace(/[\s-]/g, '');
  if (
    (/^[3456]\d{12,18}$/.test(cardDigits) && isValidLuhn(trimmed)) ||
    (colHint === 'payment_card' && /^\d{13,19}$/.test(cardDigits))
  ) {
    const syn = synthesizePaymentCard(trimmed, tracker.salt);
    tracker.recordReplacement({
      table,
      column,
      category: 'payment_card',
      canonicalInput: cardDigits,
      syntheticOutput: syn,
    });
    return { changed: true, value: syn };
  }

  if (
    CN_MOBILE_EXACT_RE.test(trimmed) ||
    INTL_PHONE_EXACT_RE.test(trimmed) ||
    (colHint === 'phone' && /^\+?\d[\d\s()-]{6,18}\d$/.test(trimmed))
  ) {
    const syn = synthesizePhone(trimmed, tracker.salt);
    tracker.recordReplacement({
      table,
      column,
      category: 'phone',
      canonicalInput: trimmed.replace(/\D/g, ''),
      syntheticOutput: syn,
    });
    return { changed: true, value: syn };
  }

  if ((IPV4_EXACT_RE.test(trimmed) && !isLoopbackOrZeroIpv4(trimmed)) || isRoutableIpv6(trimmed)) {
    const syn = synthesizeIpAddress(trimmed, tracker.salt);
    tracker.recordReplacement({
      table,
      column,
      category: 'ip_address',
      canonicalInput: trimmed.toLowerCase(),
      syntheticOutput: syn,
    });
    return { changed: true, value: syn };
  }

  if (colHint === 'birth_date' && /^\d{4}-\d{2}-\d{2}/.test(trimmed)) {
    const syn = synthesizeBirthDate(trimmed, tracker.salt);
    tracker.recordReplacement({
      table,
      column,
      category: 'birth_date',
      canonicalInput: trimmed,
      syntheticOutput: syn,
    });
    return { changed: true, value: syn };
  }

  if (colHint === 'street_address' && trimmed.length >= 4) {
    const syn = synthesizeStreetAddress(trimmed, tracker.salt);
    tracker.recordReplacement({
      table,
      column,
      category: 'street_address',
      canonicalInput: trimmed.toLowerCase(),
      syntheticOutput: syn,
    });
    return { changed: true, value: syn };
  }

  if (colHint === 'person_name' && trimmed.length >= 2 && trimmed.length <= 64 && !/^\d+$/.test(trimmed)) {
    const leafCol = String(column || '').split('.').pop();
    const syn = synthesizePersonName(trimmed, tracker.salt, leafCol);
    tracker.recordReplacement({
      table,
      column,
      category: 'person_name',
      canonicalInput: trimmed.toLowerCase(),
      syntheticOutput: syn,
    });
    return { changed: true, value: syn };
  }

  // Fallback: scan free-text logs/notes/messages for embedded PII tokens
  return scrubInlineTextPii(rawStr, { table, column, tracker });
}

function anonymizeJsonNode(node, { table = 'json_root', pathPrefix = '', tracker }) {
  if (node === null || node === undefined) return { changed: false, value: node };
  if (typeof node === 'string') {
    return anonymizeScalarString(node, { table, column: pathPrefix || 'value', tracker });
  }
  if (typeof node === 'number') {
    const colHint = classifyColumnHint(pathPrefix);
    const asStr = String(node);
    if (colHint === 'phone' && /^1[3-9]\d{9}$/.test(asStr)) {
      const syn = synthesizePhone(asStr, tracker.salt);
      tracker.recordReplacement({
        table,
        column: pathPrefix,
        category: 'phone',
        canonicalInput: asStr,
        syntheticOutput: syn,
      });
      return { changed: true, value: Number(syn) };
    }
    return { changed: false, value: node };
  }
  if (Array.isArray(node)) {
    let anyChanged = false;
    const outArr = node.map((item) => {
      const r = anonymizeJsonNode(item, { table, pathPrefix, tracker });
      if (r.changed) anyChanged = true;
      return r.value;
    });
    return { changed: anyChanged, value: outArr };
  }
  if (typeof node === 'object') {
    let anyChanged = false;
    const outObj = {};
    for (const [k, v] of Object.entries(node)) {
      const nextPath = pathPrefix ? `${pathPrefix}.${k}` : k;
      const r = anonymizeJsonNode(v, { table, pathPrefix: nextPath, tracker });
      if (r.changed) anyChanged = true;
      outObj[k] = r.value;
    }
    return { changed: anyChanged, value: outObj };
  }
  return { changed: false, value: node };
}

// ---------------------------------------------------------------------------
// 5. Parser A: PostgreSQL `COPY table (col1, col2, ...) FROM stdin; ... \.`
// ---------------------------------------------------------------------------

function normalizeSqlIdent(raw) {
  return String(raw || '')
    .trim()
    .replace(/^[`"[']+|[`"\]']+$/g, '')
    .split('.')
    .map((part) => part.replace(/^[`"[']+|[`"\]']+$/g, ''))
    .join('.');
}

function parseSqlIdentList(rawList) {
  const cols = [];
  let cur = '';
  let inQuote = '';
  for (let i = 0; i < rawList.length; i += 1) {
    const ch = rawList[i];
    if (inQuote) {
      if (ch === inQuote) inQuote = '';
      else cur += ch;
    } else if (ch === '"' || ch === '`' || ch === '[') {
      inQuote = ch === '[' ? ']' : ch;
    } else if (ch === ',') {
      if (cur.trim()) cols.push(normalizeSqlIdent(cur));
      cur = '';
    } else {
      cur += ch;
    }
  }
  if (cur.trim()) cols.push(normalizeSqlIdent(cur));
  return cols;
}

function extractCreateTableSchemas(sqlText) {
  const schemaMap = new Map();
  const re = /CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?([^\s(]+)\s*\(([\s\S]*?)\)\s*(?:ENGINE|WITH|TABLESPACE|PARTITION|;)/gi;
  let m;
  while ((m = re.exec(sqlText)) !== null) {
    const tableName = normalizeSqlIdent(m[1]);
    const body = m[2];
    const cols = [];
    let depth = 0;
    let cur = '';
    for (let i = 0; i < body.length; i += 1) {
      const ch = body[i];
      if (ch === '(') depth += 1;
      else if (ch === ')') depth = Math.max(0, depth - 1);
      if (ch === ',' && depth === 0) {
        cols.push(cur.trim());
        cur = '';
      } else {
        cur += ch;
      }
    }
    if (cur.trim()) cols.push(cur.trim());

    const colNames = [];
    for (const def of cols) {
      if (!def || /^(?:PRIMARY|FOREIGN|UNIQUE|CONSTRAINT|KEY|INDEX|CHECK)\b/i.test(def)) continue;
      const tokMatch = def.match(/^([`"[]?[A-Za-z0-9_$\u4e00-\u9fff]+[`"\]]?)\s+/);
      if (tokMatch) {
        colNames.push(normalizeSqlIdent(tokMatch[1]));
      }
    }
    if (colNames.length > 0) {
      schemaMap.set(tableName.toLowerCase(), colNames);
      const shortName = tableName.split('.').pop().toLowerCase();
      if (!schemaMap.has(shortName)) schemaMap.set(shortName, colNames);
    }
  }
  return schemaMap;
}

function unescapePgCopyField(rawField) {
  let out = '';
  for (let i = 0; i < rawField.length; i += 1) {
    const ch = rawField[i];
    if (ch === '\\' && i + 1 < rawField.length) {
      const next = rawField[i + 1];
      i += 1;
      if (next === 't') out += '\t';
      else if (next === 'n') out += '\n';
      else if (next === 'r') out += '\r';
      else if (next === 'b') out += '\b';
      else if (next === 'f') out += '\f';
      else if (next === 'v') out += '\v';
      else if (next === '\\') out += '\\';
      else out += '\\' + next;
    } else {
      out += ch;
    }
  }
  return out;
}

function escapePgCopyField(val) {
  let out = '';
  for (let i = 0; i < val.length; i += 1) {
    const ch = val[i];
    if (ch === '\\') out += '\\\\';
    else if (ch === '\t') out += '\\t';
    else if (ch === '\n') out += '\\n';
    else if (ch === '\r') out += '\\r';
    else out += ch;
  }
  return out;
}

function transformPgCopyBlocks(sqlText, { schemaMap, tracker }) {
  const lineEnding = sqlText.includes('\r\n') ? '\r\n' : '\n';
  const lines = sqlText.split(/\r?\n/);
  const outLines = [];
  let inCopy = false;
  let activeTable = '';
  let activeCols = [];
  let copyRowsProcessed = 0;

  const copyHeaderRe =
    /^\s*COPY\s+([^\s(]+)\s*(?:\(([^)]*)\))?\s+FROM\s+stdin\s*;\s*$/i;

  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i];
    if (!inCopy) {
      const m = line.match(copyHeaderRe);
      if (m) {
        inCopy = true;
        activeTable = normalizeSqlIdent(m[1]);
        if (m[2] !== undefined) {
          activeCols = parseSqlIdentList(m[2]);
        } else {
          activeCols =
            schemaMap.get(activeTable.toLowerCase()) ||
            schemaMap.get(activeTable.split('.').pop().toLowerCase()) ||
            [];
        }
      }
      outLines.push(line);
      continue;
    }

    if (line === '\\.' || line.trim() === '\\.') {
      inCopy = false;
      activeTable = '';
      activeCols = [];
      outLines.push(line);
      continue;
    }

    if (line === '') {
      outLines.push(line);
      continue;
    }

    copyRowsProcessed += 1;
    const rawCells = line.split('\t');
    const nextCells = rawCells.map((cell, idx) => {
      // Preserve PostgreSQL COPY \N NULL sentinel verbatim!
      if (cell === '\\N') return '\\N';
      const colName = activeCols[idx] || `col_${idx + 1}`;
      const decoded = unescapePgCopyField(cell);
      const res = anonymizeScalarString(decoded, {
        table: activeTable,
        column: colName,
        tracker,
      });
      return res.changed ? escapePgCopyField(res.value) : cell;
    });
    outLines.push(nextCells.join('\t'));
  }

  return {
    text: outLines.join(lineEnding),
    rowsProcessed: copyRowsProcessed,
  };
}

// ---------------------------------------------------------------------------
// 6. Parser B: SQL `INSERT INTO ... VALUES (...), (...);` State-Machine Lexer
// ---------------------------------------------------------------------------

function encodeSqlStringLiteral(val, { ansiStandardStrings, wasEscapePrefixed }) {
  if (ansiStandardStrings && !wasEscapePrefixed) {
    return `'${val.replace(/'/g, "''")}'`;
  }
  let escaped = '';
  for (let i = 0; i < val.length; i += 1) {
    const ch = val[i];
    if (ch === '\\') escaped += '\\\\';
    else if (ch === "'") escaped += "''";
    else if (ch === '\n') escaped += '\\n';
    else if (ch === '\r') escaped += '\\r';
    else if (ch === '\t') escaped += '\\t';
    else if (ch === '\0') escaped += '\\0';
    else escaped += ch;
  }
  return `${wasEscapePrefixed ? 'E' : ''}'${escaped}'`;
}

function readSqlSingleQuotedToken(src, quoteIdx, allowBackslashEscape) {
  let i = quoteIdx + 1;
  let decoded = '';
  while (i < src.length) {
    const ch = src[i];
    if (allowBackslashEscape && ch === '\\' && i + 1 < src.length) {
      const next = src[i + 1];
      i += 2;
      if (next === 'n') decoded += '\n';
      else if (next === 'r') decoded += '\r';
      else if (next === 't') decoded += '\t';
      else if (next === '0') decoded += '\0';
      else if (next === "'") decoded += "'";
      else if (next === '"') decoded += '"';
      else if (next === '\\') decoded += '\\';
      else decoded += next;
      continue;
    }
    if (ch === "'") {
      if (i + 1 < src.length && src[i + 1] === "'") {
        decoded += "'";
        i += 2;
        continue;
      }
      return { endIdx: i + 1, decoded };
    }
    decoded += ch;
    i += 1;
  }
  return { endIdx: src.length, decoded };
}

function transformSqlInserts(sqlText, { schemaMap, tracker }) {
  const ansiStandardStrings = /SET\s+standard_conforming_strings\s*=\s*on\b/i.test(sqlText);
  let out = '';
  let cursor = 0;
  let insertRowsProcessed = 0;
  const len = sqlText.length;

  function skipWsAndComments(pos) {
    let p = pos;
    while (p < len) {
      const ch = sqlText[p];
      if (ch === ' ' || ch === '\t' || ch === '\n' || ch === '\r') {
        p += 1;
      } else if (ch === '-' && sqlText[p + 1] === '-') {
        const nl = sqlText.indexOf('\n', p + 2);
        p = nl === -1 ? len : nl + 1;
      } else if (ch === '/' && sqlText[p + 1] === '*') {
        const close = sqlText.indexOf('*/', p + 2);
        p = close === -1 ? len : close + 2;
      } else {
        break;
      }
    }
    return p;
  }

  function readIdentifierToken(pos) {
    let p = skipWsAndComments(pos);
    const start = p;
    while (p < len) {
      const ch = sqlText[p];
      if (ch === '`' || ch === '"' || ch === '[') {
        const closeChar = ch === '[' ? ']' : ch;
        p += 1;
        while (p < len && sqlText[p] !== closeChar) p += 1;
        if (p < len) p += 1;
      } else if (/[A-Za-z0-9_$.\u4e00-\u9fff]/.test(ch)) {
        p += 1;
      } else {
        break;
      }
    }
    return { ident: normalizeSqlIdent(sqlText.slice(start, p)), nextPos: p };
  }

  while (cursor < len) {
    const ch = sqlText[cursor];

    // Skip comments and standalone quoted strings outside INSERT statements cleanly
    if (ch === '-' && sqlText[cursor + 1] === '-') {
      const nl = sqlText.indexOf('\n', cursor + 2);
      const end = nl === -1 ? len : nl + 1;
      out += sqlText.slice(cursor, end);
      cursor = end;
      continue;
    }
    if (ch === '#' && (cursor === 0 || sqlText[cursor - 1] === '\n')) {
      const nl = sqlText.indexOf('\n', cursor + 1);
      const end = nl === -1 ? len : nl + 1;
      out += sqlText.slice(cursor, end);
      cursor = end;
      continue;
    }
    if (ch === '/' && sqlText[cursor + 1] === '*') {
      const close = sqlText.indexOf('*/', cursor + 2);
      const end = close === -1 ? len : close + 2;
      out += sqlText.slice(cursor, end);
      cursor = end;
      continue;
    }
    if (ch === "'") {
      const tok = readSqlSingleQuotedToken(sqlText, cursor, !ansiStandardStrings);
      out += sqlText.slice(cursor, tok.endIdx);
      cursor = tok.endIdx;
      continue;
    }

    // Check for INSERT [IGNORE] INTO or REPLACE INTO
    const headSlice = sqlText.slice(cursor, cursor + 32);
    const insertMatch = headSlice.match(/^(?:INSERT(?:\s+IGNORE)?|REPLACE)\s+INTO\b/i);
    if (!insertMatch || (cursor > 0 && /[A-Za-z0-9_]/.test(sqlText[cursor - 1]))) {
      out += ch;
      cursor += 1;
      continue;
    }

    const kwEnd = cursor + insertMatch[0].length;
    const tblParsed = readIdentifierToken(kwEnd);
    if (!tblParsed.ident) {
      out += insertMatch[0];
      cursor = kwEnd;
      continue;
    }

    let p = skipWsAndComments(tblParsed.nextPos);
    let cols = [];

    // Optional (col1, col2, ...)
    if (sqlText[p] === '(') {
      const closeParen = sqlText.indexOf(')', p + 1);
      if (closeParen !== -1) {
        cols = parseSqlIdentList(sqlText.slice(p + 1, closeParen));
        p = skipWsAndComments(closeParen + 1);
      }
    } else {
      cols =
        schemaMap.get(tblParsed.ident.toLowerCase()) ||
        schemaMap.get(tblParsed.ident.split('.').pop().toLowerCase()) ||
        [];
    }

    const valuesMatch = sqlText.slice(p, p + 12).match(/^VALUES\b/i);
    if (!valuesMatch) {
      out += sqlText.slice(cursor, p);
      cursor = p;
      continue;
    }

    const valuesEnd = p + valuesMatch[0].length;
    out += sqlText.slice(cursor, valuesEnd);
    cursor = valuesEnd;

    // Parse one or more value tuples: (...), (...), ...
    while (cursor < len) {
      const wsNext = skipWsAndComments(cursor);
      out += sqlText.slice(cursor, wsNext);
      cursor = wsNext;

      if (sqlText[cursor] !== '(') break;

      out += '(';
      cursor += 1;
      insertRowsProcessed += 1;
      let colIdx = 0;

      // Parse cells inside a single (...) row tuple
      while (cursor < len) {
        const cellLead = skipWsAndComments(cursor);
        out += sqlText.slice(cursor, cellLead);
        cursor = cellLead;

        if (sqlText[cursor] === ')') {
          out += ')';
          cursor += 1;
          break;
        }

        const colName = cols[colIdx] || `col_${colIdx + 1}`;
        const isEscapePrefixed =
          (sqlText[cursor] === 'E' || sqlText[cursor] === 'e') && sqlText[cursor + 1] === "'";

        if (sqlText[cursor] === "'" || isEscapePrefixed) {
          const qStart = isEscapePrefixed ? cursor + 1 : cursor;
          const allowBs = isEscapePrefixed || !ansiStandardStrings;
          const tok = readSqlSingleQuotedToken(sqlText, qStart, allowBs);
          const rawLiteral = sqlText.slice(cursor, tok.endIdx);
          const res = anonymizeScalarString(tok.decoded, {
            table: tblParsed.ident,
            column: colName,
            tracker,
          });
          if (res.changed) {
            out += encodeSqlStringLiteral(res.value, {
              ansiStandardStrings,
              wasEscapePrefixed: isEscapePrefixed,
            });
          } else {
            out += rawLiteral;
          }
          cursor = tok.endIdx;
        } else {
          // Non-string SQL expression (NULL, numbers, UUID(), JSON_OBJECT(...), etc.)
          let exprStart = cursor;
          let parenDepth = 0;
          while (cursor < len) {
            const c = sqlText[cursor];
            if (c === "'") {
              const inner = readSqlSingleQuotedToken(sqlText, cursor, !ansiStandardStrings);
              cursor = inner.endIdx;
              continue;
            }
            if (c === '(') parenDepth += 1;
            else if (c === ')') {
              if (parenDepth === 0) break;
              parenDepth -= 1;
            } else if (c === ',' && parenDepth === 0) {
              break;
            }
            cursor += 1;
          }
          out += sqlText.slice(exprStart, cursor);
        }

        const postCell = skipWsAndComments(cursor);
        out += sqlText.slice(cursor, postCell);
        cursor = postCell;

        if (sqlText[cursor] === ',') {
          out += ',';
          cursor += 1;
          colIdx += 1;
        }
      }

      const afterTuple = skipWsAndComments(cursor);
      out += sqlText.slice(cursor, afterTuple);
      cursor = afterTuple;

      if (sqlText[cursor] === ',') {
        out += ',';
        cursor += 1;
      } else {
        break;
      }
    }
  }

  return { text: out, rowsProcessed: insertRowsProcessed };
}

// ---------------------------------------------------------------------------
// 7. Parser C: RFC 4180 CSV Parser & Writer (Quoted Commas, Newlines & `""`)
// ---------------------------------------------------------------------------

export function parseRfc4180Csv(csvText, delimiter = ',') {
  const rows = [];
  let curRow = [];
  let curCell = '';
  let inQuotes = false;
  let i = 0;
  const src = String(csvText || '').replace(/^\uFEFF/, '');

  while (i < src.length) {
    const ch = src[i];
    if (inQuotes) {
      if (ch === '"') {
        if (i + 1 < src.length && src[i + 1] === '"') {
          curCell += '"';
          i += 2;
        } else {
          inQuotes = false;
          i += 1;
        }
      } else {
        curCell += ch;
        i += 1;
      }
      continue;
    }

    if (ch === '"' && curCell === '') {
      inQuotes = true;
      i += 1;
    } else if (ch === delimiter) {
      curRow.push(curCell);
      curCell = '';
      i += 1;
    } else if (ch === '\r' || ch === '\n') {
      if (ch === '\r' && src[i + 1] === '\n') i += 2;
      else i += 1;
      curRow.push(curCell);
      rows.push(curRow);
      curRow = [];
      curCell = '';
    } else {
      curCell += ch;
      i += 1;
    }
  }

  if (curCell !== '' || curRow.length > 0) {
    curRow.push(curCell);
    rows.push(curRow);
  }
  return rows;
}

export function serializeRfc4180Csv(rows, { delimiter = ',', lineEnding = '\n', leadingBom = false } = {}) {
  const escapeCell = (val) => {
    const s = String(val ?? '');
    if (s.includes('"') || s.includes(delimiter) || s.includes('\n') || s.includes('\r')) {
      return `"${s.replace(/"/g, '""')}"`;
    }
    return s;
  };
  const body = rows.map((r) => r.map(escapeCell).join(delimiter)).join(lineEnding);
  return (leadingBom ? '\uFEFF' : '') + body;
}

function transformCsvDataset(csvText, { tableName = 'csv_export', hasHeader = true, tracker }) {
  const hasBom = csvText.startsWith('\uFEFF');
  const lineEnding = csvText.includes('\r\n') ? '\r\n' : '\n';
  const trailingNewline = /\r?\n$/.test(csvText);
  const rows = parseRfc4180Csv(csvText, ',');
  if (rows.length === 0) {
    return { text: csvText, rowsProcessed: 0 };
  }

  const headers = hasHeader ? rows[0].map((h, idx) => h.trim() || `col_${idx + 1}`) : [];
  const startRow = hasHeader ? 1 : 0;
  const outRows = hasHeader ? [rows[0]] : [];
  let dataRows = 0;

  for (let r = startRow; r < rows.length; r += 1) {
    const row = rows[r];
    if (row.length === 1 && row[0] === '') {
      outRows.push(row);
      continue;
    }
    dataRows += 1;
    outRows.push(
      row.map((cell, cIdx) => {
        const colName = headers[cIdx] || `col_${cIdx + 1}`;
        return anonymizeScalarString(cell, {
          table: tableName,
          column: colName,
          tracker,
        }).value;
      })
    );
  }

  const serialized =
    serializeRfc4180Csv(outRows, { delimiter: ',', lineEnding, leadingBom: hasBom }) +
    (trailingNewline ? lineEnding : '');
  return { text: serialized, rowsProcessed: dataRows };
}

// ---------------------------------------------------------------------------
// 8. Parser D: JSON & JSONL (NDJSON) Nested Object / Stream Transformer
// ---------------------------------------------------------------------------

function transformJsonlDataset(text, { tableName = 'jsonl_stream', tracker }) {
  const lineEnding = text.includes('\r\n') ? '\r\n' : '\n';
  const lines = text.split(/\r?\n/);
  let rowsProcessed = 0;
  const outLines = lines.map((line) => {
    const trimmed = line.trim();
    if (!trimmed) return line;
    const parsed = JSON.parse(trimmed);
    rowsProcessed += 1;
    const res = anonymizeJsonNode(parsed, { table: tableName, pathPrefix: '', tracker });
    return JSON.stringify(res.value);
  });
  return { text: outLines.join(lineEnding), rowsProcessed };
}

function transformJsonDataset(text, { tableName = 'json_payload', tracker }) {
  const parsed = JSON.parse(text);
  const rowsProcessed = Array.isArray(parsed) ? parsed.length : 1;
  const res = anonymizeJsonNode(parsed, { table: tableName, pathPrefix: '', tracker });
  const isPretty = /\n\s+["{[]/.test(text);
  return {
    text: JSON.stringify(res.value, null, isPretty ? 2 : 0) + (text.endsWith('\n') ? '\n' : ''),
    rowsProcessed,
  };
}

// ---------------------------------------------------------------------------
// 9. Format Auto-Detection & Master Anonymization Entrypoint
// ---------------------------------------------------------------------------

export function detectDatasetFormat(inputText, filenameHint = '') {
  const ext = String(filenameHint || '').trim().toLowerCase();
  const trimmed = String(inputText || '').trim();

  if (ext.endsWith('.jsonl') || ext.endsWith('.ndjson')) return 'jsonl';
  if (ext.endsWith('.json')) {
    // Check if actually multi-line JSONL despite .json extension
    if (trimmed.startsWith('{')) {
      try {
        JSON.parse(trimmed);
        return 'json';
      } catch {
        return 'jsonl';
      }
    }
    return 'json';
  }
  if (ext.endsWith('.csv')) return 'csv';
  if (ext.endsWith('.sql') || ext.endsWith('.dump')) {
    if (/^\s*COPY\s+\S+[\s\S]*?\bFROM\s+stdin\s*;/im.test(inputText)) {
      return 'pg_copy';
    }
    return 'sql_insert';
  }

  // Content-based auto-detection
  if (/^\s*COPY\s+\S+[\s\S]*?\bFROM\s+stdin\s*;/im.test(inputText)) return 'pg_copy';
  if (/\b(?:INSERT(?:\s+IGNORE)?|REPLACE)\s+INTO\s+\S+/i.test(inputText)) return 'sql_insert';

  if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
    try {
      JSON.parse(trimmed);
      return 'json';
    } catch {
      const nonEmptyLines = trimmed.split(/\r?\n/).filter((l) => l.trim().length > 0);
      if (
        nonEmptyLines.length >= 2 &&
        nonEmptyLines.every((l) => {
          try {
            JSON.parse(l);
            return true;
          } catch {
            return false;
          }
        })
      ) {
        return 'jsonl';
      }
    }
  }

  // Heuristic CSV check: >= 2 lines with consistent comma structure
  const sampleLines = trimmed.split(/\r?\n/).slice(0, 5).filter(Boolean);
  if (sampleLines.length >= 2 && sampleLines[0].includes(',')) {
    return 'csv';
  }

  return 'text';
}

export function anonymizeDataset(inputText, options = {}) {
  const rawInput = String(inputText ?? '');
  const salt = options.salt && String(options.salt).trim() ? String(options.salt).trim() : generateEphemeralSalt();
  const emailDomain = options.emailDomain || 'example.test';
  const filename = options.filename || '';
  const format = options.format && options.format !== 'auto' ? options.format : detectDatasetFormat(rawInput, filename);
  const referenceTimeIso = options.referenceTimeIso || new Date().toISOString();

  const tracker = createAuditTracker(salt, emailDomain);
  let outputText = rawInput;
  let rowsProcessed = 0;

  if (format === 'pg_copy' || format === 'sql_insert') {
    // Run BOTH PG COPY and SQL INSERT passes on SQL dumps so mixed dumps are 100% covered!
    const schemaMap = extractCreateTableSchemas(rawInput);
    const copyPass = transformPgCopyBlocks(rawInput, { schemaMap, tracker });
    const insertPass = transformSqlInserts(copyPass.text, { schemaMap, tracker });
    outputText = insertPass.text;
    rowsProcessed = copyPass.rowsProcessed + insertPass.rowsProcessed;
  } else if (format === 'csv') {
    const baseTable = filename ? filename.replace(/\.[^.]+$/, '') : 'csv_export';
    const csvRes = transformCsvDataset(rawInput, {
      tableName: baseTable,
      hasHeader: options.hasHeader !== false,
      tracker,
    });
    outputText = csvRes.text;
    rowsProcessed = csvRes.rowsProcessed;
  } else if (format === 'jsonl') {
    const baseTable = filename ? filename.replace(/\.[^.]+$/, '') : 'jsonl_stream';
    const jlRes = transformJsonlDataset(rawInput, { tableName: baseTable, tracker });
    outputText = jlRes.text;
    rowsProcessed = jlRes.rowsProcessed;
  } else if (format === 'json') {
    const baseTable = filename ? filename.replace(/\.[^.]+$/, '') : 'json_payload';
    const jRes = transformJsonDataset(rawInput, { tableName: baseTable, tracker });
    outputText = jRes.text;
    rowsProcessed = jRes.rowsProcessed;
  } else {
    const tRes = scrubInlineTextPii(rawInput, { table: 'raw_text', column: 'body', tracker });
    outputText = tRes.value;
    rowsProcessed = rawInput ? rawInput.split(/\r?\n/).length : 0;
  }

  const totalPiiScrubbed = Object.values(tracker.categories).reduce((acc, n) => acc + n, 0);
  const inputSha256 = sha256Hex(rawInput);
  const outputSha256 = sha256Hex(outputText);
  const saltFingerprint = sha256Hex(`seedmask-salt-fp:${salt}`).slice(0, 16);
  const certificateId = `SMK-${sha256Hex(`${inputSha256}:${outputSha256}:${saltFingerprint}`).slice(0, 12).toUpperCase()}`;

  const columnsSummary = Array.from(tracker.columnMap.values())
    .map((entry) => ({
      table: entry.table,
      column: entry.column,
      category: entry.category,
      scrubbedCount: entry.scrubbedCount,
      uniqueEntities: entry.uniqueSet.size,
      sampleSyntheticValue: entry.sampleSyntheticValue,
    }))
    .sort((a, b) => b.scrubbedCount - a.scrubbedCount || a.table.localeCompare(b.table));

  const auditCertificate = {
    schemaVersion: '1.0',
    tool: 'SeedMask Deterministic PII Anonymizer',
    certificateId,
    generatedAt: referenceTimeIso,
    detectedFormat: format,
    filename: filename || 'inline-input',
    rowsProcessed,
    totalPiiScrubbed,
    uniqueEntitiesMapped: tracker.uniqueCommitments.size,
    saltFingerprint,
    reversiblePlaintextStored: false,
    checksumGuarantees: {
      paymentCards: 'ISO/IEC 7812 Luhn Mod-10 (400000 test BIN)',
      cnResidentIds: 'GB 11643-1999 / ISO 7064 Mod 11-2 (18-digit)',
      emails: `RFC 2606 safe domain (@${emailDomain.replace(/^@+/, '')})`,
      ipv4: 'RFC 5737 TEST-NET-3 (203.0.113.0/24)',
    },
    digests: {
      inputSha256,
      outputSha256,
    },
    countsByCategory: { ...tracker.categories },
    columnsSummary,
  };

  return {
    status: 'SANITIZED',
    detectedFormat: format,
    rowsProcessed,
    totalPiiScrubbed,
    uniqueEntitiesMapped: tracker.uniqueCommitments.size,
    saltFingerprint,
    sanitizedOutput: outputText,
    auditCertificate,
  };
}

// ---------------------------------------------------------------------------
// 10. Unmasked PII Exposure Scanner (CI Gate & Pre-Commit Seed Auditor)
// ---------------------------------------------------------------------------

function maskPreview(val) {
  const s = String(val || '');
  if (s.length <= 6) return '***';
  return `${s.slice(0, 3)}***${s.slice(-2)}`;
}

export function auditUnmaskedPii(inputText, options = {}) {
  const raw = String(inputText ?? '');
  const filename = options.filename || 'seed-input';
  const redactFindings = options.redactFindings !== false;
  const lines = raw.split(/\r?\n/);
  const findings = [];

  for (let idx = 0; idx < lines.length; idx += 1) {
    const line = lines[idx];
    const lineNo = idx + 1;

    // 1. Live / Non-RFC-2606 Emails
    const emailMatches = line.matchAll(/\b([A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,24})\b/g);
    for (const m of emailMatches) {
      if (!isSafeEmailDomain(m[1])) {
        findings.push({
          code: 'UNMASKED_EMAIL',
          severity: 'HIGH',
          category: 'email',
          file: filename,
          line: lineNo,
          preview: redactFindings ? maskPreview(m[1]) : m[1],
          detail: 'Email uses a live/resolvable domain outside RFC 2606 (.test / .example / .invalid / example.com).',
        });
      }
    }

    // 2. Valid 18-digit GB 11643-1999 CN Resident IDs
    if (!options.allowSyntheticCnIds) {
      const idMatches = line.matchAll(/(?<![\dA-Za-z])(\d{17}[\dXx])(?![\dA-Za-z])/g);
      for (const m of idMatches) {
        if (isValidCnResidentId(m[1])) {
          findings.push({
            code: 'UNMASKED_CN_RESIDENT_ID',
            severity: 'CRITICAL',
            category: 'cn_resident_id',
            file: filename,
            line: lineNo,
            preview: redactFindings ? `${m[1].slice(0, 4)}**********${m[1].slice(-2)}` : m[1],
            detail: 'Detected checksum-valid 18-digit GB 11643-1999 Chinese Resident ID.',
          });
        }
      }
    }

    // 3. Luhn Payment Cards outside safe 400000 / 411111 / 424242 test BINs
    const cardMatches = line.matchAll(/(?<!\d)([3456]\d{3}[-\s]\d{4}[-\s]\d{4}[-\s]\d{4}|[3456]\d{12,18})(?!\d)/g);
    for (const m of cardMatches) {
      const digits = m[1].replace(/\D/g, '');
      if (digits.length === 18 && isValidCnResidentId(digits)) continue;
      if (isValidLuhn(digits) && !/^(?:400000|411111|424242|555555)/.test(digits)) {
        findings.push({
          code: 'UNMASKED_PAYMENT_CARD',
          severity: 'CRITICAL',
          category: 'payment_card',
          file: filename,
          line: lineNo,
          preview: redactFindings ? `${digits.slice(0, 4)}-****-****-${digits.slice(-4)}` : m[1],
          detail: 'Detected Luhn-valid payment card number outside standard sandbox test BINs.',
        });
      }
    }

    // 4. Unredacted Secret Tokens / JWTs
    const secMatches = line.matchAll(
      /\b(eyJ[A-Za-z0-9_-]{4,}\.eyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}|(?:sk_live_|sk_test_|sk-proj-|rk_live_|ghp_|gho_|github_pat_|AKIA)[A-Za-z0-9_-]{12,})\b/g
    );
    for (const m of secMatches) {
      if (!/REDACTED_EXAMPLE|smk_test_EXAMPLE_REDACTED/i.test(m[1])) {
        findings.push({
          code: 'UNMASKED_SECRET_OR_JWT',
          severity: 'CRITICAL',
          category: 'secret_token',
          file: filename,
          line: lineNo,
          preview: redactFindings ? maskPreview(m[1]) : m[1],
          detail: 'Detected unredacted API key or JWT bearer credential in seed/fixture file.',
        });
      }
    }

    // 5. Public routable IPv4 outside RFC 5737 / RFC 1918 / loopback
    const ipMatches = line.matchAll(
      /(?<![\d.])((?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3})(?![\d.])/g
    );
    for (const m of ipMatches) {
      const ip = m[1];
      const isPrivateOrSafe =
        isRfc5737Ipv4(ip) ||
        isLoopbackOrZeroIpv4(ip) ||
        /^10\./.test(ip) ||
        /^192\.168\./.test(ip) ||
        /^172\.(?:1[6-9]|2\d|3[01])\./.test(ip);
      if (!isPrivateOrSafe) {
        findings.push({
          code: 'UNMASKED_PUBLIC_IPV4',
          severity: 'MEDIUM',
          category: 'ip_address',
          file: filename,
          line: lineNo,
          preview: redactFindings ? `${ip.split('.').slice(0, 2).join('.')}.x.x` : ip,
          detail: 'Public routable IPv4 detected outside RFC 5737 documentation blocks (203.0.113.0/24).',
        });
      }
    }
  }

  const counts = {
    CRITICAL: findings.filter((f) => f.severity === 'CRITICAL').length,
    HIGH: findings.filter((f) => f.severity === 'HIGH').length,
    MEDIUM: findings.filter((f) => f.severity === 'MEDIUM').length,
  };

  return {
    status: findings.length === 0 ? 'CLEAN' : 'EXPOSED',
    filename,
    totalFindings: findings.length,
    counts,
    findings,
  };
}

// ---------------------------------------------------------------------------
// 11. Compliance Audit Report Exporters (Markdown & CSV — Zero Plaintext!)
// ---------------------------------------------------------------------------

export function exportMarkdownAuditReport(result, options = {}) {
  const cert = result.auditCertificate;
  const lang = options.lang === 'zh' ? 'zh' : 'en';

  if (lang === 'zh') {
    const catRows = Object.entries(cert.countsByCategory)
      .map(([k, v]) => `| \`${k}\` | ${v} |`)
      .join('\n');
    const colRows =
      cert.columnsSummary.length > 0
        ? cert.columnsSummary
            .map(
              (c) =>
                `| \`${c.table}\` | \`${c.column}\` | \`${c.category}\` | ${c.scrubbedCount} | ${c.uniqueEntities} | \`${c.sampleSyntheticValue}\` |`
            )
            .join('\n')
        : '| — | — | — | 0 | 0 | — |';

    return [
      `# SeedMask 数据脱敏合规证明书（${cert.certificateId}）`,
      '',
      `- **生成时间**：\`${cert.generatedAt}\``,
      `- **识别格式**：\`${cert.detectedFormat}\`（文件：\`${cert.filename}\`）`,
      `- **处理记录行数**：\`${cert.rowsProcessed}\``,
      `- **脱敏字段总数**：\`${cert.totalPiiScrubbed}\`（去重实体映射：\`${cert.uniqueEntitiesMapped}\`）`,
      `- **会话盐值指纹（不可逆）**：\`${cert.saltFingerprint}\``,
      `- **原始明文留存**：\`0 字节（严格不落盘）\``,
      `- **输入 SHA-256**：\`${cert.digests.inputSha256}\``,
      `- **输出 SHA-256**：\`${cert.digests.outputSha256}\``,
      '',
      '## 1. 校验位与格式保真规范',
      '',
      `- **银行卡号**：${cert.checksumGuarantees.paymentCards}`,
      `- **18 位身份证号**：${cert.checksumGuarantees.cnResidentIds}`,
      `- **测试邮箱域名**：${cert.checksumGuarantees.emails}`,
      `- **文档保留 IP**：${cert.checksumGuarantees.ipv4}`,
      '',
      '## 2. 按敏感类别统计',
      '',
      '| 敏感类别 | 替换次数 |',
      '| :--- | ---: |',
      catRows,
      '',
      '## 3. 按数据表与字段统计（仅展示脱敏后假名样本）',
      '',
      '| 数据表 / 来源 | 字段名 | 识别类别 | 替换次数 | 唯一实体数 | 脱敏后样本示例 |',
      '| :--- | :--- | :--- | ---: | ---: | :--- |',
      colRows,
      '',
    ].join('\n');
  }

  const catRows = Object.entries(cert.countsByCategory)
    .map(([k, v]) => `| \`${k}\` | ${v} |`)
    .join('\n');
  const colRows =
    cert.columnsSummary.length > 0
      ? cert.columnsSummary
          .map(
            (c) =>
              `| \`${c.table}\` | \`${c.column}\` | \`${c.category}\` | ${c.scrubbedCount} | ${c.uniqueEntities} | \`${c.sampleSyntheticValue}\` |`
          )
          .join('\n')
      : '| — | — | — | 0 | 0 | — |';

  return [
    `# SeedMask Anonymization Audit Certificate (${cert.certificateId})`,
    '',
    `- **Generated At**: \`${cert.generatedAt}\``,
    `- **Detected Format**: \`${cert.detectedFormat}\` (\`${cert.filename}\`)`,
    `- **Rows Processed**: \`${cert.rowsProcessed}\``,
    `- **Total PII Scrubbed**: \`${cert.totalPiiScrubbed}\` (Unique HMAC Entities: \`${cert.uniqueEntitiesMapped}\`)`,
    `- **Ephemeral Salt Fingerprint**: \`${cert.saltFingerprint}\``,
    `- **Reversible Plaintext Stored**: \`false (0 bytes)\``,
    `- **Input SHA-256**: \`${cert.digests.inputSha256}\``,
    `- **Output SHA-256**: \`${cert.digests.outputSha256}\``,
    '',
    '## 1. Format-Preserving & Checksum Guarantees',
    '',
    `- **Payment Cards**: ${cert.checksumGuarantees.paymentCards}`,
    `- **18-Digit CN Resident IDs**: ${cert.checksumGuarantees.cnResidentIds}`,
    `- **Safe Emails**: ${cert.checksumGuarantees.emails}`,
    `- **Documentation IPv4**: ${cert.checksumGuarantees.ipv4}`,
    '',
    '## 2. Scrubbed Counts by Category',
    '',
    '| Category | Scrubbed Count |',
    '| :--- | ---: |',
    catRows,
    '',
    '## 3. Column-Level Audit Summary (Synthetic Samples Only)',
    '',
    '| Table / Source | Column | Category | Scrubbed | Unique Entities | Synthetic Sample |',
    '| :--- | :--- | :--- | ---: | ---: | :--- |',
    colRows,
    '',
  ].join('\n');
}

export function exportColumnsAuditCsv(result, options = {}) {
  const cert = result.auditCertificate;
  const isZh = options.lang === 'zh';
  const header = isZh
    ? ['证书编号', '数据表', '字段名', '敏感类别', '替换次数', '唯一实体数', '脱敏后样本']
    : ['certificate_id', 'table', 'column', 'category', 'scrubbed_count', 'unique_entities', 'synthetic_sample'];
  const rows = [
    header,
    ...cert.columnsSummary.map((c) => [
      cert.certificateId,
      c.table,
      c.column,
      c.category,
      String(c.scrubbedCount),
      String(c.uniqueEntities),
      c.sampleSyntheticValue,
    ]),
  ];
  return serializeRfc4180Csv(rows, { leadingBom: isZh });
}
