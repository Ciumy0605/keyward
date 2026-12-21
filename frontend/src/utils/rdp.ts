/**
 * `rdp://` URLs → downloadable `.rdp` connection files.
 *
 * Why a file and not a link: `rdp://` is NOT a registered scheme on Windows
 * desktop. The Microsoft Remote Desktop apps register it on mobile/macOS, and
 * `mstsc.exe` registers nothing at all, so a plain link is a click that does
 * nothing on the machines this is for. A `.rdp` file is a plain text config
 * that every Windows opens with mstsc, no registry change needed.
 *
 * The password can NOT be embedded: the `password 51:b:` field wants a DPAPI
 * blob bound to the target user and machine, which a browser cannot produce.
 * The caller copies the password to the clipboard instead and Windows asks for
 * it — see `prompt for credentials` below.
 *
 * SECURITY. The URL is user-supplied text that travels between team members
 * through a shared credential, and `.rdp` files can carry settings that run
 * programs on connect (`alternate shell`) or hand local drives to the remote
 * host (`drivestoredirect`). So:
 *   - only `full address`, `username` and `domain` are ever read from the URL;
 *     every other parameter is dropped, whatever it says;
 *   - the host is validated against a hostname/IPv4/bracketed-IPv6 pattern;
 *   - CR/LF and control characters are stripped from every value, so nothing
 *     in the URL can open a new line and inject a directive of its own.
 */

export interface RdpTarget {
  host: string;
  port: number;
  username?: string;
  domain?: string;
}

export const RDP_DEFAULT_PORT = 3389;

const RDP_SCHEME = /^rdp:\/\//i;
/** Hostname, IPv4, or bracketed IPv6. Deliberately strict: this string is
 * written verbatim into the .rdp file. */
const HOST_RE = /^(?:\[[0-9A-Fa-f:.]+\]|[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?)$/;

/** Strip anything that could break out of a `key:type:value` line. */
function clean(value: string, maxLen = 256): string {
  // eslint-disable-next-line no-control-regex
  return value.replace(/[\x00-\x1F\x7F]/g, "").trim().slice(0, maxLen);
}

function splitHostPort(raw: string): { host: string; port: number } | null {
  let rest = clean(raw);
  if (!rest) return null;
  let host: string;
  let portPart = "";
  if (rest.startsWith("[")) {
    // Bracketed IPv6: [::1] or [::1]:3389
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

/** `rdp://full%20address=s:host:3389&username=s:utente` — the format the
 * Microsoft Remote Desktop clients publish. Only three keys are honoured. */
function parseParamForm(body: string): RdpTarget | null {
  const params = new Map<string, string>();
  for (const pair of body.split("&")) {
    const eq = pair.indexOf("=");
    if (eq <= 0) continue;
    let key: string;
    let value: string;
    try {
      key = decodeURIComponent(pair.slice(0, eq)).trim().toLowerCase();
      value = decodeURIComponent(pair.slice(eq + 1));
    } catch {
      continue; // malformed percent-encoding: ignore this pair
    }
    // Values are typed: "s:text", "i:42". Drop the prefix when present.
    const typed = /^[sib]:/i.exec(value);
    if (typed) value = value.slice(2);
    params.set(key, value);
  }
  const address = params.get("full address") ?? params.get("fulladdress");
  if (!address) return null;
  const hp = splitHostPort(address);
  if (!hp) return null;
  const username = clean(params.get("username") ?? "");
  const domain = clean(params.get("domain") ?? "", 64);
  return { ...hp, username: username || undefined, domain: domain || undefined };
}

/** `rdp://host` and `rdp://host:3389`. Any path/query/fragment is discarded. */
function parseHostForm(body: string): RdpTarget | null {
  const stop = body.search(/[/?#]/);
  const authority = stop >= 0 ? body.slice(0, stop) : body;
  // Tolerate an inline user, "rdp://utente@host": RDP has no such syntax, but
  // people write it anyway and the intent is unambiguous.
  const at = authority.lastIndexOf("@");
  const username = at > 0 ? clean(authority.slice(0, at)) : "";
  const hp = splitHostPort(at > 0 ? authority.slice(at + 1) : authority);
  if (!hp) return null;
  return { ...hp, username: username || undefined };
}

/**
 * Parse an `rdp://` URL in any of the three supported shapes. Returns null for
 * everything else — the caller uses that to decide whether the RDP button
 * exists at all.
 */
export function parseRdpUrl(raw: string | undefined | null): RdpTarget | null {
  const url = (raw ?? "").trim();
  if (!RDP_SCHEME.test(url)) return null;
  const body = url.slice("rdp://".length);
  if (!body) return null;
  // The parameter form is recognised by its typed values ("=s:", "=i:").
  return /=[sib]:/i.test(body) ? parseParamForm(body) : parseHostForm(body);
}

/**
 * Build the .rdp file. `fallbackUsername` is the credential's own username,
 * used when the URL doesn't carry one.
 *
 * `prompt for credentials:i:1` is what makes Windows ask for the password
 * (which we cannot embed) instead of failing with an empty one.
 */
export function buildRdpFile(target: RdpTarget, fallbackUsername?: string): string {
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
  // CRLF: mstsc reads LF-only files, but every Windows tool that touches them
  // writes CRLF and a user opening one in Notepad should not see a single line.
  return lines.join("\r\n") + "\r\n";
}

/**
 * The URL to hand to the OS protocol handler.
 *
 * It must be a URL the *browser* accepts, which rules out the Microsoft
 * parameter form: `rdp://full address=s:host:3389` has no valid authority, and
 * assigning it to location.href throws "is not a valid URL". `user@host:port`
 * is a well-formed authority, and the handler understands it.
 *
 * Built from the parsed target, never from the raw field.
 */
export function rdpLaunchUrl(target: RdpTarget, fallbackUsername?: string): string {
  const user = clean(target.username || fallbackUsername || "");
  const authority = user ? `${encodeURIComponent(user)}@${target.host}` : target.host;
  return `rdp://${authority}:${target.port}`;
}

/** Safe filename for the download, derived from the credential title. */
export function rdpFileName(title: string | undefined, target: RdpTarget): string {
  const base = clean(title ?? "", 60).replace(/[^\w.\- ]+/g, "").trim();
  return `${base || target.host}.rdp`;
}
