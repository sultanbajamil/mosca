import crypto from "node:crypto";
export const kp = crypto.generateKeyPairSync("rsa", { modulusLength: 2048 });
