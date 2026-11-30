import crypto from "node:crypto";
export const enc = (k, iv) => crypto.createCipheriv("aes-128-cbc", k, iv);
