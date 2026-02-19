"use strict";
var __importDefault = (this && this.__importDefault) || function (mod) {
    return (mod && mod.__esModule) ? mod : { "default": mod };
};
Object.defineProperty(exports, "__esModule", { value: true });
exports.devat = exports.verifyToken = exports.createToken = void 0;
const crypto_1 = __importDefault(require("crypto"));
const DEVAT_VERSION = 0x01;
const SALT_LENGTH = 16;
const IV_LENGTH = 12;
const HMAC_LENGTH = 64;
const AUTH_TAG_LENGTH = 16;
function deriveKeys(secret, salt) {
    const master = crypto_1.default.createHmac('sha512', salt).update(secret).digest();
    return {
        encKey: master.subarray(0, 32),
        hmacKey: master.subarray(32, 64),
    };
}
function sealToken(payload, secret) {
    const salt = crypto_1.default.randomBytes(SALT_LENGTH);
    const iv = crypto_1.default.randomBytes(IV_LENGTH);
    const { encKey, hmacKey } = deriveKeys(secret, salt);
    const cipher = crypto_1.default.createCipheriv('aes-256-gcm', encKey, iv);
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
    const hmac = crypto_1.default.createHmac('sha512', hmacKey).update(body).digest();
    return Buffer.concat([body, hmac]).toString('hex');
}
function unsealToken(token, secret) {
    let raw;
    try {
        raw = Buffer.from(token, 'hex');
    }
    catch {
        throw new Error('Invalid token format');
    }
    const minLength = 1 + SALT_LENGTH + IV_LENGTH + AUTH_TAG_LENGTH + HMAC_LENGTH + 1;
    if (raw.length < minLength)
        throw new Error('Invalid token');
    const body = raw.subarray(0, raw.length - HMAC_LENGTH);
    const hmacReceived = raw.subarray(raw.length - HMAC_LENGTH);
    const version = body[0];
    if (version !== DEVAT_VERSION)
        throw new Error('Unsupported token version');
    let offset = 1;
    const salt = body.subarray(offset, offset + SALT_LENGTH);
    offset += SALT_LENGTH;
    const iv = body.subarray(offset, offset + IV_LENGTH);
    offset += IV_LENGTH;
    const authTag = body.subarray(offset, offset + AUTH_TAG_LENGTH);
    offset += AUTH_TAG_LENGTH;
    const encrypted = body.subarray(offset);
    const { encKey, hmacKey } = deriveKeys(secret, salt);
    const hmacExpected = crypto_1.default.createHmac('sha512', hmacKey).update(body).digest();
    if (!crypto_1.default.timingSafeEqual(hmacReceived, hmacExpected)) {
        throw new Error('Invalid signature');
    }
    const decipher = crypto_1.default.createDecipheriv('aes-256-gcm', encKey, iv);
    decipher.setAuthTag(authTag);
    let decrypted;
    try {
        decrypted = decipher.update(encrypted) + decipher.final('utf8');
    }
    catch {
        throw new Error('Decryption failed');
    }
    const payload = JSON.parse(decrypted);
    if (payload.exp && payload.exp < Math.floor(Date.now() / 1000)) {
        throw new Error('Token expired');
    }
    return payload;
}
const createToken = (payload, secret, expiresInSeconds) => {
    const data = { ...payload };
    if (expiresInSeconds)
        data.exp = Math.floor(Date.now() / 1000) + expiresInSeconds;
    return sealToken(data, secret);
};
exports.createToken = createToken;
const verifyToken = (token, secret) => {
    return unsealToken(token, secret);
};
exports.verifyToken = verifyToken;
exports.devat = {
    createToken: exports.createToken,
    verifyToken: exports.verifyToken,
};
