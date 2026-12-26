// Creates the Cap site key used by Caddy, unless already done: logs in with
// the admin key, then writes the site and secret keys to /keys.

const post = (path, body, headers) =>
  fetch(`http://cap:3000${path}`, {
    method: "POST",
    headers: { "Content-Type": "application/json", ...headers },
    body: JSON.stringify(body),
  });

if (!(await Bun.file("/keys/site_key").exists())) {
  // capd may still be starting
  let res;
  for (let i = 0; i < 30 && !res?.ok; i++) {
    if (i) await Bun.sleep(1000);
    res = await post("/auth/login", { admin_key: process.env.ADMIN_KEY }).catch(() => null);
  }
  if (!res?.ok) throw new Error(`Cap login failed: ${res?.status}`);
  const { session_token, hashed_token } = await res.json();
  const auth = { Authorization: `Bearer ${btoa(JSON.stringify({ token: session_token, hash: hashed_token }))}` };
  res = await post("/server/keys", { name: "caddy" }, auth);
  if (!res.ok) throw new Error(`Cap key creation failed: ${res.status}`);
  const { siteKey, secretKey } = await res.json();
  // the site key last, as it marks the work done
  await Bun.write("/keys/secret_key", secretKey);
  await Bun.write("/keys/site_key", siteKey);
}
