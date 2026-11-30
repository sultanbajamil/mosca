import crypto from "node:crypto";
export const digest = (s) => crypto.createHash("md5").update(s).digest("hex");
