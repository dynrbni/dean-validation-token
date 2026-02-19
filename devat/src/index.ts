import crypto from 'crypto';

export interface TokenPayload {
  [key: string]: any;
  exp?: number;
}

const DEVAT_VERSION = 0x01;
const SALT_LENGTH = 16;
const IV_LENGTH = 12;
const HMAC_LENGTH = 64;
const AUTH_TAG_LENGTH = 16;

function deriveKeys(secret: string, salt: Buffer): { encKey: Buffer; hmacKey: Buffer } {
  const master = crypto.createHmac('sha512', salt).update(secret).digest();
  return {
    encKey: master.subarray(0, 32),
    hmacKey: master.subarray(32, 64),
  };
}

function sealToken(payload: object, secret: string): string {
  const salt = crypto.randomBytes(SALT_LENGTH);
  const iv = crypto.randomBytes(IV_LENGTH);
  const { encKey, hmacKey } = deriveKeys(secret, salt);

  const cipher = crypto.createCipheriv('aes-256-gcm', encKey, iv);
  const encrypted = Buffer.concat([
    cipher.update(JSON.stringify(payload), 'utf8'),
    cipher.final(),
  ]);
  const authTag = cipher.getAuthTag();

  const body = Buffer.concat([
    Buffer.from([DEVAT_VERSION]),
    salt,
    iv,
    authTag,
    encrypted,
  ]);

  const hmac = crypto.createHmac('sha512', hmacKey).update(body).digest();

  return Buffer.concat([body, hmac]).toString('hex');
}

function unsealToken(token: string, secret: string): TokenPayload {
  let raw: Buffer;
  try {
    raw = Buffer.from(token, 'hex');
  } catch {
    throw new Error('Invalid token format');
  }

  const minLength = 1 + SALT_LENGTH + IV_LENGTH + AUTH_TAG_LENGTH + HMAC_LENGTH + 1;
  if (raw.length < minLength) throw new Error('Invalid token');

  const body = raw.subarray(0, raw.length - HMAC_LENGTH);
  const hmacReceived = raw.subarray(raw.length - HMAC_LENGTH);

  const version = body[0];
  if (version !== DEVAT_VERSION) throw new Error('Unsupported token version');

  let offset = 1;
  const salt = body.subarray(offset, offset + SALT_LENGTH); offset += SALT_LENGTH;
  const iv = body.subarray(offset, offset + IV_LENGTH); offset += IV_LENGTH;
  const authTag = body.subarray(offset, offset + AUTH_TAG_LENGTH); offset += AUTH_TAG_LENGTH;
  const encrypted = body.subarray(offset);

  const { encKey, hmacKey } = deriveKeys(secret, salt);

  const hmacExpected = crypto.createHmac('sha512', hmacKey).update(body).digest();
  if (!crypto.timingSafeEqual(hmacReceived, hmacExpected)) {
    throw new Error('Invalid signature');
  }

  const decipher = crypto.createDecipheriv('aes-256-gcm', encKey, iv);
  decipher.setAuthTag(authTag);
  let decrypted: string;
  try {
    decrypted = decipher.update(encrypted) + decipher.final('utf8');
  } catch {
    throw new Error('Decryption failed');
  }

  const payload: TokenPayload = JSON.parse(decrypted);
  if (payload.exp && payload.exp < Math.floor(Date.now() / 1000)) {
    throw new Error('Token expired');
  }

  return payload;
}

export const createToken = (payload: TokenPayload, secret: string, expiresInSeconds?: number): string => {
  const data = { ...payload };
  if (expiresInSeconds) data.exp = Math.floor(Date.now() / 1000) + expiresInSeconds;
  return sealToken(data, secret);
};

export const verifyToken = (token: string, secret: string): TokenPayload => {
  return unsealToken(token, secret);
};

export const devat = {
  createToken,
  verifyToken,
};
