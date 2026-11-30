export async function run(data: BufferSource) {
  await crypto.subtle.digest("SHA-1", data);
  return crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign"]);
}
