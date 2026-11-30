import crypto from "node:crypto";
export const h = crypto.createHash("sha384").update("ok").digest("hex");
export const c = (k, iv) => crypto.createCipheriv("aes-256-gcm", k, iv);
