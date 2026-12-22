import {
  AndFilter,
  Client,
  ConfidentialityRequiredError,
  EqualityFilter,
  FilterParser,
  InvalidCredentialsError,
  NoSuchObjectError,
  StrongAuthRequiredError,
  type Entry,
  type Filter,
} from "ldapts";
import {
  defaultDirectoryPort,
  type DirectoryConnection,
  type DirectoryDiagnosis,
  type DirectoryGroup,
  type DirectoryPerson,
  type DirectorySecurity,
} from "@sbom/shared";
import { DirectoryError, type DirectoryConnector, type PasswordCheck } from "./connector.js";
import { readCaFolder, subjectOf, trustedCertificates } from "../../lib/ca-certificates.js";
import { servedChain, type ServedCertificate } from "./server-chain.js";

export { trustedCertificates };

/**
 * Active Directory over LDAP.
 *
 * - Three ways to connect (`security`): LDAPS (TLS from the start, 636), StartTLS (389, switched
 *   to TLS before the service account signs in) and plain (389, unencrypted). Plain is for
 *   directories that offer nothing else; the administrator has to accept it when saving.
 * - Trusts the usual public authorities, the installation's own CA certificates (ca/, mounted
 *   at /certs - where the organization's root goes for a TLS-inspecting proxy too), and an
 *   optional certificate pasted on the screen. Never "accept any certificate".
 * - objectGUID is the permanent id of people and groups: names and even DNs change on a rename
 *   or a move between OUs, the GUID does not.
 * - A group's members, nested groups included, are read by following its member list (in
 *   ranges for long lists). The groups a person is in still use AD's in-chain matching rule
 *   (1.2.840.113556.1.4.1941): run over the members of all groups, that rule outlasted the time
 *   limit on large domains.
 * - Paged results, so a search past AD's 1,000-entry page limit is read whole.
 * - Every value placed in a filter is escaped (RFC 4515), so a group or address can never
 *   change the shape of the query.
 */

const TIMEOUT_MS = 10_000;
const PAGE_SIZE = 500;
const IN_CHAIN = "1.2.840.113556.1.4.1941";
/** userAccountControl bit for a disabled account. */
const ACCOUNTDISABLE = 0x2;
const PERSON = "(objectCategory=person)(objectClass=user)";
const GROUP = "(objectClass=group)";

/** RFC 4515: the five characters that would change a filter's meaning. */
export function escapeFilterValue(value: string): string {
  return value.replace(/[\\*()\0]/g, (c) => "\\" + c.charCodeAt(0).toString(16).padStart(2, "0"));
}

/**
 * AD's objectGUID bytes as the usual text form. The first three parts are stored little-endian,
 * which is why the text and the byte order differ ({b0b1b2b3...} -> b3b2b1b0-...).
 */
export function guidToString(bytes: Buffer): string {
  if (bytes.length !== 16) throw new Error(`an objectGUID has 16 bytes, not ${bytes.length}`);
  const h = (i: number) => bytes[i]!.toString(16).padStart(2, "0");
  return (
    h(3) + h(2) + h(1) + h(0) + "-" + h(5) + h(4) + "-" + h(7) + h(6) + "-" + h(8) + h(9) + "-" +
    h(10) + h(11) + h(12) + h(13) + h(14) + h(15)
  );
}

/**
 * The text form back as the bytes AD stores, in its byte order. Searched as bytes, in a filter
 * object: written into filter text, bytes above 0x7f would be re-encoded as UTF-8 and match nothing.
 */
export function guidToBytes(guid: string): Buffer {
  const hex = guid.replace(/-/g, "").toLowerCase();
  if (!/^[0-9a-f]{32}$/.test(hex)) throw new DirectoryError("search_failed", "Not a directory id.", guid);
  const b = (i: number) => hex.slice(i * 2, i * 2 + 2);
  return Buffer.from([3, 2, 1, 0, 5, 4, 7, 6, 8, 9, 10, 11, 12, 13, 14, 15].map(b).join(""), "hex");
}

/** Member names looked up in one search. */
const DN_BATCH = 100;

function isGroupEntry(entry: Entry): boolean {
  const v = entry.objectClass;
  return (Array.isArray(v) ? v : [v]).some((c) => String(c).toLowerCase() === "group");
}

/**
 * The member values in one answer and the last position they reach, or null when this was the
 * end of the list. A server that does not hand out ranges sends a plain "member": all of it.
 */
export function memberRange(entry: Entry | undefined): { values: string[]; last: number | null } | null {
  if (!entry) return null;
  const key = Object.keys(entry).find((k) => /^member(;range=\d+-(\d+|\*))?$/i.test(k));
  if (!key) return null;
  const v = entry[key];
  const values = (Array.isArray(v) ? v : [v])
    .filter((x) => x !== undefined)
    .map((x) => (Buffer.isBuffer(x) ? x.toString("utf8") : String(x)));
  const end = /;range=\d+-(\d+)$/i.exec(key)?.[1];
  return { values, last: end === undefined ? null : Number(end) };
}

/** `classes` (filter text) and objectGUID equal to `guid`. */
function byGuid(classes: string, guid: string): Filter {
  return new AndFilter({
    filters: [FilterParser.parseString(`(&${classes})`), new EqualityFilter({ attribute: "objectGUID", value: guidToBytes(guid) })],
  });
}

/** Whether a userAccountControl value marks the account disabled. */
export function isDisabled(userAccountControl: string | null): boolean {
  if (!userAccountControl) return false;
  const n = Number.parseInt(userAccountControl, 10);
  return Number.isFinite(n) && (n & ACCOUNTDISABLE) !== 0;
}

function text(entry: Entry, attribute: string): string | null {
  const v = entry[attribute];
  if (v === undefined) return null;
  const first = Array.isArray(v) ? v[0] : v;
  if (first === undefined) return null;
  return Buffer.isBuffer(first) ? first.toString("utf8") : String(first);
}

function guidOf(entry: Entry): string | null {
  const v = entry.objectGUID;
  const first = Array.isArray(v) ? v[0] : v;
  return Buffer.isBuffer(first) && first.length === 16 ? guidToString(first) : null;
}

/** A failure explained: which step, what to do. */
export function explain(error: unknown): DirectoryError {
  if (error instanceof DirectoryError) return error;
  const e = error as { code?: unknown; message?: string };
  const message = e?.message ?? String(error);
  const code = typeof e?.code === "string" ? e.code : "";
  if (error instanceof StrongAuthRequiredError || error instanceof ConfidentialityRequiredError) {
    return new DirectoryError("encryption_required", "The server refuses to sign in over an unencrypted connection.", message);
  }
  if (error instanceof InvalidCredentialsError) {
    return new DirectoryError("bind_rejected", "The directory refused the service account's user name or password.", message);
  }
  if (error instanceof NoSuchObjectError) {
    return new DirectoryError("base_dn_not_found", "The base DN does not exist in this directory.", message);
  }
  /*
    A referral (LDAP result 10, AD's "0000202B: RefErr"): the base DN names a place outside this
    domain, and the server points elsewhere. Nearly always a base DN with parts missing, such as
    DC=corp for corp.example.com.
  */
  if ((error as { code?: unknown })?.code === 10 || /RefErr|0000202B/.test(message)) {
    return new DirectoryError("base_dn_not_found", "The base DN is not in this domain.", message);
  }
  if (code === "CERT_HAS_EXPIRED") {
    return new DirectoryError("tls_untrusted", "The server's certificate has expired.", `${code}: ${message}`);
  }
  if (code === "CERT_NOT_YET_VALID") {
    return new DirectoryError("tls_untrusted", "The server's certificate is not valid yet. Check the clocks.", `${code}: ${message}`);
  }
  if (/CERT|SELF_SIGNED|UNABLE_TO_(GET|VERIFY)/.test(code)) {
    return new DirectoryError("tls_untrusted", "The server's certificate is not trusted.", `${code}: ${message}`);
  }
  if (code === "ERR_TLS_CERT_ALTNAME_INVALID") {
    return new DirectoryError("tls_untrusted", "The server's certificate is for a different name.", message);
  }
  if (["ECONNREFUSED", "ENOTFOUND", "EAI_AGAIN", "ETIMEDOUT", "EHOSTUNREACH", "ENETUNREACH", "ECONNRESET"].includes(code) || /timeout/i.test(message)) {
    return new DirectoryError("unreachable", "The server could not be reached.", code ? `${code}: ${message}` : message);
  }
  if (/tls|ssl|handshake/i.test(message)) {
    return new DirectoryError("tls_failed", "The secure connection could not be set up.", message);
  }
  return new DirectoryError("search_failed", "The directory answered with an error.", message);
}

const TLS_FAILED: Record<DirectorySecurity, string> = {
  ldaps:
    "The server may not offer LDAPS on this port. Try StartTLS on 389, or ask for LDAPS (636) to be enabled on the domain controllers.",
  starttls:
    "The server did not switch to TLS. It may have no certificate for LDAP: try LDAPS on 636, or ask for a certificate on the domain controllers.",
  plain: "Plain connections use no TLS; check the port.",
};

/** What to do about a failure. Depends on how the connection is made for some of them. */
export function hintFor(code: DirectoryDiagnosis["code"], security: DirectorySecurity): string | null {
  if (code === "tls_failed") return TLS_FAILED[security];
  return HINTS[code];
}

const HINTS: Record<DirectoryDiagnosis["code"], string | null> = {
  ok: null,
  not_configured: "Fill in the connection and save it first.",
  secrets_key_missing: "SECRETS_KEY is not set on this installation, so the password cannot be stored or read.",
  unreachable:
    "Check the server name and port (636 for LDAPS, 389 for StartTLS and plain), and that the firewall lets this installation reach it. On Windows Server the request comes from the platform's virtual machine.",
  tls_untrusted:
    "Put the CA that issued the server's certificate in the installation's ca folder (or paste it here), with the root CA above it if they differ, and use the name the certificate was issued for. PEM or DER (.cer) files both work.",
  tls_failed: null,
  encryption_required: "Use StartTLS on 389 or LDAPS on 636. This server allows signing in over an encrypted connection only.",
  bind_rejected:
    "Check the account (user@domain, DOMAIN\\name or its DN) and the password. An expired or locked password is refused the same way.",
  base_dn_not_found:
    "Write the whole domain, one DC= per part: corp.example.com is DC=corp,DC=example,DC=com. Detect, next to the field, fills it in from the server.",
  search_failed: "The account may lack read rights there. A normal domain account can read users and groups.",
};

export class LdapConnector implements DirectoryConnector {
  constructor(
    private readonly conn: DirectoryConnection & { bindPassword: string },
    private readonly caDir: string | null,
  ) {}

  private get security(): DirectorySecurity {
    return this.conn.security ?? "ldaps";
  }

  /**
   * Switches a plain connection to TLS. A server that cannot (no certificate, or StartTLS not
   * offered) answers with an LDAP error rather than a TLS one, so that is reported as tls_failed;
   * certificate problems keep their own explanation.
   */
  private async startTls(client: Client, options: { ca: string[]; servername: string; minVersion: "TLSv1.2" }): Promise<void> {
    try {
      await client.startTLS(options);
    } catch (error) {
      const e = explain(error);
      if (e.code === "unreachable" || e.code === "tls_untrusted") throw e;
      throw new DirectoryError("tls_failed", "The server did not accept StartTLS.", e.detail ?? e.message);
    }
  }

  /** Signs in as the service account on the first server that answers and runs `work`; always unbinds. */
  private async session<T>(work: (client: Client, server: string) => Promise<T>): Promise<T> {
    return this.connect(this.conn.bindUser, this.conn.bindPassword, work);
  }

  /** Signs in as `bindUser` on the first server that answers and runs `work`; always unbinds. */
  private async connect<T>(bindUser: string, bindPassword: string, work: (client: Client, server: string) => Promise<T>): Promise<T> {
    const security = this.security;
    const ca = security === "plain" ? [] : trustedCertificates(this.caDir, this.conn.caCertificate);
    let last: DirectoryError | null = null;
    for (const entry of this.conn.servers) {
      const [host, port] = entry.includes(":") ? entry.split(":") : [entry, String(this.conn.port ?? defaultDirectoryPort(security))];
      const tlsOptions = { ca, servername: host ?? entry, minVersion: "TLSv1.2" as const };
      const client = new Client({
        url: `${security === "ldaps" ? "ldaps" : "ldap"}://${host}:${port}`,
        timeout: TIMEOUT_MS,
        connectTimeout: TIMEOUT_MS,
        ...(security === "ldaps" ? { tlsOptions } : {}),
        strictDN: false,
      });
      try {
        if (security === "starttls") await this.startTls(client, tlsOptions);
        await client.bind(bindUser, bindPassword);
        return await work(client, entry);
      } catch (error) {
        last = explain(error);
        if (last.code === "tls_untrusted" && host) last = await this.whyUntrusted(last, host, Number(port), ca);
        // Another server can help only when this one could not be reached or not secured;
        // a wrong password or base is wrong everywhere.
        if (!["unreachable", "tls_failed", "tls_untrusted", "encryption_required"].includes(last.code)) throw last;
      } finally {
        await client.unbind().catch(() => undefined);
      }
    }
    throw last ?? new DirectoryError("not_configured", "No server is configured.");
  }

  /**
   * Adds to a refused certificate what the server sent and what this installation trusts, so the
   * message names the missing CA. The usual cause, once the root is in place, is a server that
   * does not send the intermediate CA between its certificate and the root.
   */
  private async whyUntrusted(error: DirectoryError, host: string, port: number, ca: string[]): Promise<DirectoryError> {
    if (/expired|not valid yet/.test(error.message)) return error;
    const chain = await servedChain(host, port, this.security);
    const folder = readCaFolder(this.caDir).report;
    const pasted = this.conn.caCertificate?.trim() ? subjectOf(this.conn.caCertificate) : null;
    const trustedSubjects = new Set(
      ca.map((pem) => subjectOf(pem)).filter((x): x is string => x !== null).map(normalizeDn),
    );
    return untrustedExplained(error, chain, folder, pasted, trustedSubjects);
  }

  private async search(client: Client, filter: string | Filter, attributes: string[], sizeLimit = 0, base = this.conn.baseDn): Promise<Entry[]> {
    const { searchEntries } = await client.search(base, {
      scope: "sub",
      filter,
      attributes,
      explicitBufferAttributes: ["objectGUID"],
      paged: sizeLimit > 0 && sizeLimit < PAGE_SIZE ? false : { pageSize: PAGE_SIZE },
      ...(sizeLimit > 0 ? { sizeLimit } : {}),
    });
    // AD stops at the limit; some servers (Samba) ignore it and send everything.
    return sizeLimit > 0 ? searchEntries.slice(0, sizeLimit) : searchEntries;
  }

  private toGroup(entry: Entry): DirectoryGroup | null {
    const id = guidOf(entry);
    if (!id) return null;
    return { id, name: text(entry, "cn") ?? entry.dn, dn: entry.dn, description: text(entry, "description") };
  }

  private toPerson(entry: Entry): DirectoryPerson | null {
    const id = guidOf(entry);
    if (!id) return null;
    const email = text(entry, this.conn.emailAttribute);
    return {
      id,
      email: email ? email.trim().toLowerCase() : null,
      name: text(entry, "displayName") ?? text(entry, "cn"),
      enabled: !isDisabled(text(entry, "userAccountControl")),
      login: text(entry, "sAMAccountName"),
      mail: text(entry, "mail")?.trim() || null,
    };
  }

  private readonly personAttributes = () => [
    "objectGUID",
    "displayName",
    "cn",
    "userAccountControl",
    "sAMAccountName",
    ...new Set(["mail", this.conn.emailAttribute]),
  ];
  private readonly groupAttributes = ["objectGUID", "cn", "description"];

  async test(): Promise<DirectoryDiagnosis> {
    const at = new Date().toISOString();
    let server: string | null = this.conn.servers[0] ?? null;
    try {
      const sample = await this.session(async (client, answered) => {
        server = answered;
        // The base itself must exist: a typo there would otherwise read as "no groups found".
        await client.search(this.conn.baseDn, { scope: "base", filter: "(objectClass=*)", attributes: ["1.1"] });
        return (await this.search(client, GROUP, ["objectGUID"], 50)).length;
      });
      const how = { ldaps: "over LDAPS", starttls: "with StartTLS", plain: "unencrypted" }[this.security];
      return {
        ok: true,
        code: "ok",
        summary: `Connected to ${server} ${how}, signed in, and found ${sample}${sample === 50 ? "+" : ""} group(s).`,
        hint: sample === 0 ? "No groups under this base DN: check that it is the domain's base." : null,
        detail: null,
        server,
        sampleGroups: sample,
        security: this.security,
        at,
      };
    } catch (error) {
      const e = explain(error);
      return {
        ok: false,
        code: e.code,
        summary: e.message,
        hint: hintFor(e.code, this.security),
        detail: e.detail,
        server,
        sampleGroups: null,
        security: this.security,
        at,
      };
    }
  }

  /** The domain's base DN, read from the server's root entry (defaultNamingContext). */
  async detectBaseDn(): Promise<{ baseDn: string | null; server: string }> {
    return this.session(async (client, server) => {
      const { searchEntries } = await client.search("", { scope: "base", filter: "(objectClass=*)", attributes: ["defaultNamingContext"] });
      const entry = searchEntries[0];
      return { baseDn: entry ? text(entry, "defaultNamingContext") : null, server };
    });
  }

  async findGroups(query: string, limit = 25): Promise<DirectoryGroup[]> {
    const q = escapeFilterValue(query.trim());
    const filter = `(&${GROUP}(|(cn=*${q}*)(description=*${q}*)))`;
    return this.session(async (client) =>
      (await this.search(client, filter, this.groupAttributes, limit))
        .map((e) => this.toGroup(e))
        .filter((g): g is DirectoryGroup => g !== null)
        .sort((a, b) => a.name.localeCompare(b.name)),
    ).catch((error) => {
      throw explain(error);
    });
  }

  async listGroups(options: { searchBase?: string | null; nameStartsWith?: string | null }): Promise<DirectoryGroup[]> {
    const start = options.nameStartsWith?.trim();
    const filter = start ? `(&${GROUP}(cn=${escapeFilterValue(start)}*))` : GROUP;
    const base = options.searchBase?.trim() || this.conn.baseDn;
    return this.session(async (client) =>
      (await this.search(client, filter, this.groupAttributes, 0, base))
        .map((e) => this.toGroup(e))
        .filter((g): g is DirectoryGroup => g !== null),
    ).catch((error) => {
      throw explain(error);
    });
  }

  async group(id: string): Promise<DirectoryGroup | null> {
    const filter = byGuid(GROUP, id);
    return this.session(async (client) => {
      const [entry] = await this.search(client, filter, this.groupAttributes, 1);
      return entry ? this.toGroup(entry) : null;
    }).catch((error) => {
      throw explain(error);
    });
  }

  /**
   * Everyone in a group, people in nested groups included. Read by following the group's member
   * list, a few cheap lookups by name. Asking AD instead for "everyone in the group's chain"
   * (the in-chain rule) makes it test every account under the base, which on a large domain
   * outlasts the time limit: the sync then failed with "operation timed out" while the
   * connection test and searches worked.
   */
  async members(groupId: string): Promise<DirectoryPerson[]> {
    return this.session(async (client) => {
      const [group] = await this.search(client, byGuid(GROUP, groupId), ["objectGUID"], 1);
      if (!group) throw new DirectoryError("search_failed", "The group no longer exists in the directory.", groupId);
      const people = new Map<string, DirectoryPerson>();
      const groupsSeen = new Set<string>([group.dn.toLowerCase()]);
      let groups = [group.dn];
      // Level by level; a group seen once is not read again, so a loop of groups ends.
      while (groups.length > 0) {
        const nested: string[] = [];
        for (const dn of groups) {
          const listed = await this.memberDns(client, dn);
          for (let i = 0; i < listed.length; i += DN_BATCH) {
            const names = listed.slice(i, i + DN_BATCH).map((d) => `(distinguishedName=${escapeFilterValue(d)})`);
            const filter = `(&(|(&${PERSON})${GROUP})(|${names.join("")}))`;
            for (const entry of await this.search(client, filter, [...this.personAttributes(), "objectClass"])) {
              if (isGroupEntry(entry)) {
                if (!groupsSeen.has(entry.dn.toLowerCase())) {
                  groupsSeen.add(entry.dn.toLowerCase());
                  nested.push(entry.dn);
                }
                continue;
              }
              const person = this.toPerson(entry);
              if (person) people.set(person.id, person);
            }
          }
        }
        groups = nested;
      }
      return [...people.values()];
    }).catch((error) => {
      throw explain(error);
    });
  }

  /**
   * The names on one group's member list. AD hands a long list out in ranges (1,500 values at a
   * time by default) and says which range it sent: "member;range=0-1499", the last one ending "*".
   */
  private async memberDns(client: Client, dn: string): Promise<string[]> {
    const all: string[] = [];
    let start = 0;
    for (;;) {
      const { searchEntries } = await client.search(dn, {
        scope: "base",
        filter: "(objectClass=*)",
        attributes: [`member;range=${start}-*`],
      });
      const sent = memberRange(searchEntries[0]);
      if (!sent) return all;
      all.push(...sent.values);
      if (sent.last === null || sent.values.length === 0) return all;
      start = sent.last + 1;
    }
  }

  async personByEmail(email: string): Promise<DirectoryPerson | null> {
    const filter = `(&${PERSON}(${this.conn.emailAttribute}=${escapeFilterValue(email.trim())}))`;
    return this.session(async (client) => {
      const found = await this.search(client, filter, this.personAttributes(), 2);
      // Two people with one address is a directory problem; matching either would be a guess.
      if (found.length !== 1) return null;
      return this.toPerson(found[0]!);
    }).catch((error) => {
      throw explain(error);
    });
  }

  async personForSignIn(userName: string): Promise<(DirectoryPerson & { dn: string }) | null> {
    const typed = userName.trim();
    // DOMAIN\name: AD's sign-in name is the part after the backslash.
    const bare = typed.includes("\\") ? typed.slice(typed.lastIndexOf("\\") + 1) : typed;
    if (!bare) return null;
    const v = escapeFilterValue(bare);
    const filter = `(&${PERSON}(|(sAMAccountName=${v})(userPrincipalName=${v})(${this.conn.emailAttribute}=${v})))`;
    return this.session(async (client) => {
      const found = await this.search(client, filter, this.personAttributes(), 2);
      // Two people answering to one name: signing in as either would be a guess.
      if (found.length !== 1) return null;
      const person = this.toPerson(found[0]!);
      return person ? { ...person, dn: found[0]!.dn } : null;
    }).catch((error) => {
      throw explain(error);
    });
  }

  async checkPassword(dn: string, password: string): Promise<PasswordCheck> {
    // An empty password makes an LDAP bind anonymous, which "succeeds": never let one through.
    if (!dn || password.length === 0) return "wrong";
    try {
      await this.connect(dn, password, async () => undefined);
      return "ok";
    } catch (error) {
      const e = explain(error);
      if (e.code !== "bind_rejected") throw e;
      // AD says why in the message: "... data 775, ..." and so on.
      const data = /data ([0-9a-f]{3})/i.exec(`${e.detail ?? ""} ${e.message}`)?.[1]?.toLowerCase();
      if (data === "775") return "locked";
      if (data === "532" || data === "773") return "expired";
      if (data === "533" || data === "701") return "disabled";
      return "wrong";
    }
  }

  async groupsOf(personId: string): Promise<string[]> {
    return (await this.memberOf(personId)).map((g) => g.id);
  }

  async memberOf(personId: string): Promise<DirectoryGroup[]> {
    return this.session(async (client) => {
      const [person] = await this.search(client, byGuid(PERSON, personId), ["objectGUID"], 1);
      if (!person) return [];
      const filter = `(&${GROUP}(member:${IN_CHAIN}:=${escapeFilterValue(person.dn)}))`;
      return (await this.search(client, filter, this.groupAttributes))
        .map((e) => this.toGroup(e))
        .filter((g): g is DirectoryGroup => g !== null)
        .sort((a, b) => a.name.localeCompare(b.name));
    }).catch((error) => {
      throw explain(error);
    });
  }

  async person(id: string): Promise<DirectoryPerson | null> {
    return this.session(async (client) => {
      const [entry] = await this.search(client, byGuid(PERSON, id), this.personAttributes(), 1);
      return entry ? this.toPerson(entry) : null;
    }).catch((error) => {
      throw explain(error);
    });
  }

  async findPeople(query: string, limit = 25): Promise<DirectoryPerson[]> {
    const q = escapeFilterValue(query.trim());
    const fields = ["cn", "displayName", "sAMAccountName", "userPrincipalName", this.conn.emailAttribute];
    const filter = `(&${PERSON}(|${[...new Set(fields)].map((f) => `(${f}=*${q}*)`).join("")}))`;
    return this.session(async (client) =>
      (await this.search(client, filter, this.personAttributes(), limit))
        .map((e) => this.toPerson(e))
        .filter((p): p is DirectoryPerson => p !== null)
        .sort((a, b) => (a.name ?? "").localeCompare(b.name ?? "")),
    ).catch((error) => {
      throw explain(error);
    });
  }
}

/** Distinguished names compared without spacing or case differences. */
function normalizeDn(dn: string): string {
  return dn.replace(/\s*,\s*/g, ",").toLowerCase();
}

/** The refused-certificate error, with the served chain and the trusted CAs in words. */
export function untrustedExplained(
  error: DirectoryError,
  chain: ServedCertificate[] | null,
  folder: { loaded: { file: string; subject: string | null }[]; skipped: string[] },
  pasted: string | null,
  trustedSubjects: Set<string>,
): DirectoryError {
  const lines: string[] = [];
  let summary = error.message;
  if (chain && chain.length > 0) {
    const leaf = chain[0]!;
    lines.push(`The server sent: ${chain.map((c, i) => `${i + 1}. ${c.subject} (issued by ${c.issuer})`).join("; ")}.`);
    // The first issuer in the chain that is neither sent nor trusted is the one missing.
    const sent = new Set(chain.map((c) => normalizeDn(c.subject)));
    const missing = chain.find((c) => !sent.has(normalizeDn(c.issuer)) && !trustedSubjects.has(normalizeDn(c.issuer)));
    if (missing) {
      summary = `The server's certificate is not trusted: its issuer, ${missing.issuer}, is not among the trusted CA certificates.`;
    } else if (chain.length === 1 && normalizeDn(leaf.subject) === normalizeDn(leaf.issuer)) {
      summary = "The server's certificate is self-signed and not trusted.";
    }
  }
  if (folder.loaded.length > 0) {
    lines.push(`Trusted from the ca folder: ${folder.loaded.map((c) => `${c.subject ?? "unreadable certificate"} (${c.file})`).join("; ")}.`);
  } else {
    lines.push("No certificates were found in the ca folder.");
  }
  if (folder.skipped.length > 0) lines.push(`Not certificates, so ignored: ${folder.skipped.join(", ")}.`);
  if (pasted) lines.push(`Pasted on this screen: ${pasted}.`);
  if (error.detail) lines.push(error.detail);
  return new DirectoryError(error.code, summary, lines.join("\n"));
}
