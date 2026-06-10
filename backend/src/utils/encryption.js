import crypto from 'crypto';
import config from '../config/config.js';

const { aesSecretKey, algorithm } = config.encryption;

export const encryptAes = (text) => {
  const iv = crypto.randomBytes(16);
  const key = Buffer.from(aesSecretKey);
  const cipher = crypto.createCipheriv(algorithm, key, iv);
  
  let encrypted = cipher.update(text, 'utf8', 'hex');
  encrypted += cipher.final('hex');
  
  // Return IV and encrypted data separated by colon
  return iv.toString('hex') + ':' + encrypted;
};

export const decryptAes = (encryptedData) => {
  const [ivHex, encrypted] = encryptedData.split(':');
  const iv = Buffer.from(ivHex, 'hex');
  const key = Buffer.from(aesSecretKey);
  const decipher = crypto.createDecipheriv(algorithm, key, iv);
  
  let decrypted = decipher.update(encrypted, 'hex', 'utf8');
  decrypted += decipher.final('utf8');
  
  return decrypted;
};

export default { encryptAes, decryptAes };
