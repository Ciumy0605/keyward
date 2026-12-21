/**
 * `rdp://` URLs → downloadable `.rdp` connection files.
 *
 * Port of the web app's frontend/src/utils/rdp.ts. The two are kept in sync by
 * hand: the extension has no build step, so it cannot import the TypeScript
 * source. Any fix here belongs there too, and vice versa.
 *
 * Why a file and not a link: `rdp://` is NOT a registered scheme on Windows
 * desktop. `mstsc.exe` registers no handler, so a plain link is a click that
 * does nothing on the machines this is for. A `.rdp` file is plain text that
 * every Windows opens with mstsc, no registry change needed.
 *
 * The password can NOT be embedded (the `password 51:b:` field wants a DPAPI
 * blob bound to the target user and machine), so the caller copies it to the
 * clipboard and Windows prompts for it.
 *
 * SECURITY. The URL is user-supplied text that travels between team members
 * inside a shared credential, and `.rdp` files can carry settings that run
 * programs on connect (`alternate shell`) or expose local drives to the remote
 * host (`drivestoredirect`). So: only `full address`, `username` and `domain`
 * are read, the host is pattern-validated, and control characters are stripped
 * so nothing can open a new line and inject a directive of its own.
 */

export const RDP_DEFAULT_PORT = 3389;

const RDP_SCHEME = /^rdp:\/\//i;
const HOST_RE = /^(?:\[[0-9A-Fa-f:.]+\]|[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?)$/;

function clean(value, maxLen = 256) {
  return String(value ?? "")
    .replace(/[\x00-\x1F\x7F]/g, "")
    .trim()
    .slice(0, maxLen);
}

function splitHostPort(raw) {
  const rest = clean(raw);
  if (!rest) return null;
  let host;
  let portPart = "";
  if (rest.startsWith("[")) {
    const end = rest.indexOf("]");
    if (end < 0) return null;
    host = rest.slice(0, end + 1);
    portPart = rest.slice(end + 1).replace(/^:/, "");
  } else {
    const colon = rest.lastIndexOf(":");
    if (colon > 0) {
      host = rest.slice(0, colon);
      portPart = rest.slice(colon + 1);
    } else {
      host = rest;
    }
  }
  if (!HOST_RE.test(host)) return null;
  let port = RDP_DEFAULT_PORT;
  if (portPart) {
    const n = Number(portPart);
    if (!Number.isInteger(n) || n < 1 || n > 65535) return null;
    port = n;
  }
  return { host, port };
}

/** `rdp://full%20address=s:host:3389&username=s:utente` — the Microsoft form.
 * Only three keys are honoured; everything else is dropped. */
function parseParamForm(body) {
  const params = new Map();
  for (const pair of body.split("&")) {
    const eq = pair.indexOf("=");
    if (eq <= 0) continue;
    let key;
    let value;
    try {
      key = decodeURIComponent(pair.slice(0, eq)).trim().toLowerCase();
      value = decodeURIComponent(pair.slice(eq + 1));
    } catch (e) {
      continue; // malformed percent-encoding
    }
    if (/^[sib]:/i.test(value)) value = value.slice(2);
    params.set(key, value);
  }
  const address = params.get("full address") ?? params.get("fulladdress");
  if (!address) return null;
  const hp = splitHostPort(address);
  if (!hp) return null;
  const username = clean(params.get("username") ?? "");
  const domain = clean(params.get("domain") ?? "", 64);
  return {
    host: hp.host,
    port: hp.port,
    username: username || undefined,
    domain: domain || undefined,
  };
}

/** `rdp://host` and `rdp://host:3389`. Path/query/fragment are discarded. */
function parseHostForm(body) {
  const stop = body.search(/[/?#]/);
  const authority = stop >= 0 ? body.slice(0, stop) : body;
  const at = authority.lastIndexOf("@");
  const username = at > 0 ? clean(authority.slice(0, at)) : "";
  const hp = splitHostPort(at > 0 ? authority.slice(at + 1) : authority);
  if (!hp) return null;
  return { host: hp.host, port: hp.port, username: username || undefined };
}

/** Parse an `rdp://` URL in any supported shape; null for anything else — which
 * is what decides whether the RDP button exists at all. */
export function parseRdpUrl(raw) {
  const url = String(raw ?? "").trim();
  if (!RDP_SCHEME.test(url)) return null;
  const body = url.slice("rdp://".length);
  if (!body) return null;
  return /=[sib]:/i.test(body) ? parseParamForm(body) : parseHostForm(body);
}

/** Build the .rdp file. `prompt for credentials:i:1` is what makes Windows ask
 * for the password we cannot embed. */
export function buildRdpFile(target, fallbackUsername) {
  const user = clean(target.username || fallbackUsername || "");
  const lines = [
    `full address:s:${target.host}:${target.port}`,
    "prompt for credentials:i:1",
    "authentication level:i:2",
    "screen mode id:i:2",
    "redirectclipboard:i:1",
    "audiomode:i:0",
  ];
  if (user) lines.splice(1, 0, `username:s:${user}`);
  if (target.domain) lines.splice(1, 0, `domain:s:${target.domain}`);
  return lines.join("\r\n") + "\r\n";
}

/**
 * The URL to hand to the OS protocol handler.
 *
 * It must be a URL the *browser* accepts, which rules out the Microsoft
 * parameter form: `rdp://full address=s:host:3389` has no valid authority and
 * assigning it to location.href throws "is not a valid URL". `user@host:port`
 * is a well-formed authority, and the handler understands it.
 */
export function rdpLaunchUrl(target, fallbackUsername) {
  const user = clean(target.username || fallbackUsername || "");
  const authority = user ? `${encodeURIComponent(user)}@${target.host}` : target.host;
  return `rdp://${authority}:${target.port}`;
}

/** Safe filename for the download, derived from the credential title. */
export function rdpFileName(title, target) {
  const base = clean(title ?? "", 60)
    .replace(/[^\w.\- ]+/g, "")
    .trim();
  return `${base || target.host}.rdp`;
}
