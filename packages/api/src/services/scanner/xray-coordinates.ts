import type { ScannablePackage } from "./grype-output.js";

/**
 * Translating this platform's packages into the component identifiers Xray understands.
 *
 * Grype is handed a CycloneDX document and matches purls directly. Xray's graph scan takes a
 * flat list of its own coordinate strings - `npm://lodash:4.17.15`, `gav://group:artifact:v`
 * - so every package has to be rewritten, and a package that cannot be rewritten cannot be
 * assessed at all.
 *
 * ## The rule that matters: unmapped is not clean
 *
 * A package this module returns `null` for is never submitted, and must never be recorded as
 * having been assessed. That distinction is the whole reason this file is separate and
 * tested: silently dropping a package produces a scan that reports no findings for it, which
 * is indistinguishable from a package that was checked and found safe.
 *
 * On a typical container image the packages at risk of being dropped are the operating-system
 * ones, and they are roughly two thirds of the component list - the exact figure from the
 * Xray-generated SBOM this was designed against was 413 deb packages out of 613 components.
 *
 * ## The schemes are a best-known mapping, not a guarantee
 *
 * JFrog documents the coordinate forms, but which ones a *particular* Xray deployment
 * actually holds data for depends on its version, its licence tier and which feeds it
 * synchronises. Rather than assume, the scanner probes each ecosystem with a known-vulnerable
 * canary (see `XRAY_CANARIES`) and reports the ones that come back empty as uncovered. So a
 * mistake in this table degrades to "not assessed" rather than to a false all-clear.
 */

/**
 * Raise when a package's Xray name changes. It is part of the scanners' watermark, so every
 * package is matched again: one sent under a name Xray did not know is stored as checked with
 * nothing found. 2 = the forms proven on 2026-12-15 (code names, source packages, pypi, ...).
 */
export const XRAY_NAMING = 2;

/**
 * Canonical ecosystem (purl type, as this platform stores it) -> Xray scheme.
 *
 * Every form below was proven against a live Xray (3.150) on 2026-12-15 with
 * `scripts/xray-probe.py`: a known-vulnerable package written in each candidate form, and only
 * the forms that came back with findings kept. Ecosystems that matched nothing in any form
 * (conda, cocoapods, hex, cran, bower) are absent, so their packages stay "not checked".
 */
const SCHEMES: Record<string, string> = {
  npm: "npm",
  maven: "gav",
  // `pip://` matched nothing; `pypi://` is what JFrog's CLI sends and what the server knows.
  pypi: "pypi",
  golang: "go",
  nuget: "nuget",
  composer: "composer",
  // `gem://` matched nothing; `rubygems://` did.
  gem: "rubygems",
  cargo: "cargo",
  conan: "conan",
  pub: "pub",
  swift: "swift",
  deb: "deb",
  rpm: "rpm",
  apk: "alpine",
  // Programs Syft recognised as plain files (Node, Java, Python copied into an image).
  generic: "cpp",
};

/**
 * Debian and Ubuntu releases by number -> the code name Xray keys on.
 *
 * Ubuntu matched only by code name (`ubuntu:22.04` found nothing), so an Ubuntu release missing
 * here is not submitted. Debian matched by number as well, which is the fallback for a release
 * newer than this table.
 */
const DEBIAN_CODENAMES: Record<string, string> = {
  "7": "wheezy",
  "8": "jessie",
  "9": "stretch",
  "10": "buster",
  "11": "bullseye",
  "12": "bookworm",
  "13": "trixie",
  "14": "forky",
};

const UBUNTU_CODENAMES: Record<string, string> = {
  "14.04": "trusty",
  "16.04": "xenial",
  "18.04": "bionic",
  "20.04": "focal",
  "22.04": "jammy",
  "23.04": "lunar",
  "23.10": "mantic",
  "24.04": "noble",
  "24.10": "oracular",
  "25.04": "plucky",
  "25.10": "questing",
  "26.04": "resolute",
};

/**
 * RPM distributions Xray knows by their major release alone (`rpm://8:...`, `rpm://2023:...`).
 * Named forms (`amzn:2023`, `oraclelinux:8`, `sles:15`) matched nothing, and Fedora, Photon
 * and Mariner matched in no form, so those stay "not checked".
 */
const RPM_DISTROS = new Set(["rhel", "centos", "rocky", "almalinux", "ol", "amzn", "sles"]);

/**
 * Programs Syft finds as plain files, by the name Syft gives them -> the `cpp://` name that
 * matched. Where two names matched, the product's own name was chosen (`nodejs` over `node`,
 * `openjdk` over `jdk`, which also matches Oracle's commercial JDK advisories).
 */
const BINARY_NAMES: Record<string, string> = {
  node: "nodejs",
  nodejs: "nodejs",
  python: "python",
  openjdk: "openjdk",
  curl: "curl",
  nginx: "nginx",
  busybox: "busybox",
  redis: "redis",
  postgresql: "postgresql",
  sqlite: "sqlite",
  zlib: "zlib",
  openssl: "openssl",
  /*
    Added 2026-12-20 (probe round 3 on the owner's Xray 3.150, names checked against Syft 1.57
    on the official images). PHP is found as php-cli, php-fpm and libphp (whose purl names it
    php); Xray knows it only as php. Not added: perl, mysql and mariadb (their official images
    install them as OS packages, so Syft's file names could not be confirmed), bash, glibc and
    git (OS packages in practice), and .NET (Xray matched it under no name).
    No XRAY_NAMING bump: only programs found as files are affected, and migration 0046 queues
    exactly those again instead of the whole estate.
  */
  php: "php",
  "php-cli": "php",
  "php-fpm": "php",
  libphp: "php",
  httpd: "httpd",
  haproxy: "haproxy",
  memcached: "memcached",
  ruby: "ruby",
  erlang: "erlang",
};

/** `ubuntu-22.04` -> { id: "ubuntu", release: "22.04" }. */
function splitDistro(distro: string | undefined): { id: string; release: string } | null {
  if (!distro) return null;
  const match = /^([a-z][a-z-]*?)-(\d[\w.]*|edge)$/i.exec(distro.trim());
  return match ? { id: match[1]!.toLowerCase(), release: match[2]!.toLowerCase() } : null;
}

/**
 * `alpine-3.18.6` -> `3.18`, `alpine-edge` -> `edge`: the release Xray identifies an Alpine
 * package by. Both proven; the full `3.18.6` matched nothing.
 */
function alpineRelease(distro: string | undefined): string | null {
  if (!distro) return null;
  const withoutName = distro.trim().replace(/^[a-z]+-/i, "");
  if (/^edge$/i.test(withoutName)) return "edge";
  const match = /^(\d+)\.(\d+)/.exec(withoutName);
  return match ? `${match[1]}.${match[2]}` : null;
}

/** The `<distro>:<release>` part of a deb identifier, or null when Xray would not know it. */
function debRelease(distro: string | undefined): string | null {
  const parsed = splitDistro(distro);
  if (!parsed) return null;
  if (parsed.id === "ubuntu") {
    const name = UBUNTU_CODENAMES[parsed.release.split(".").slice(0, 2).join(".")];
    return name ? `ubuntu:${name}` : null;
  }
  if (parsed.id === "debian") {
    const major = parsed.release.split(".")[0]!;
    if (!/^\d+$/.test(major)) return null;
    return `debian:${DEBIAN_CODENAMES[major] ?? major}`;
  }
  return null;
}

/** The major release of an RPM distribution Xray knows (`rhel-8.9` -> `8`), or null. */
function rpmRelease(distro: string | undefined): string | null {
  const parsed = splitDistro(distro);
  if (!parsed || !RPM_DISTROS.has(parsed.id)) return null;
  const major = parsed.release.split(".")[0]!;
  return /^\d+$/.test(major) ? major : null;
}

interface ParsedPurl {
  type: string;
  namespace: string | null;
  name: string;
  version: string | null;
  /**
   * Qualifiers, lowercased by key.
   *
   * Read for operating-system packages (`distro`, `upstream`, `epoch`); everything else
   * ignores them.
   */
  qualifiers: Record<string, string>;
}

/**
 * Enough of the purl spec to build a coordinate, and no more.
 *
 * Subpaths are discarded. Qualifiers are kept for the operating-system packages, whose
 * identifiers need the distribution release and the source package.
 */
export function parsePurl(purl: string): ParsedPurl | null {
  if (!purl.startsWith("pkg:")) return null;

  // Order matters: the subpath separator may legally appear after qualifiers.
  const withoutSubpath = purl.split("#")[0]!;
  const [beforeQualifiers, rawQualifiers] = withoutSubpath.split("?");
  const body = beforeQualifiers!.slice("pkg:".length);

  const qualifiers: Record<string, string> = {};
  for (const pair of (rawQualifiers ?? "").split("&")) {
    if (pair === "") continue;
    const eq = pair.indexOf("=");
    if (eq <= 0) continue;
    qualifiers[decodeURIComponent(pair.slice(0, eq)).toLowerCase()] = decodeURIComponent(
      pair.slice(eq + 1),
    );
  }

  const at = body.lastIndexOf("@");
  // A bare `@` at position 0 would be a scoped npm name with no type, which is not a purl.
  const version = at > 0 ? decodeURIComponent(body.slice(at + 1)) : null;
  const path = at > 0 ? body.slice(0, at) : body;

  const segments = path.split("/").filter((s) => s !== "");
  if (segments.length < 2) return null;

  const type = decodeURIComponent(segments[0]!).toLowerCase();
  const name = decodeURIComponent(segments[segments.length - 1]!);
  const namespace =
    segments.length > 2
      ? segments.slice(1, -1).map(decodeURIComponent).join("/")
      : null;

  if (name === "") return null;
  return { type, namespace, name, version: version === "" ? null : version, qualifiers };
}

/**
 * The Xray component identifier for one package, or null when it cannot be expressed.
 *
 * Null has one meaning and it is load-bearing: this package will not be submitted, and the
 * caller must record it as unassessed rather than as assessed-and-clean.
 */
export function toXrayCoordinate(pkg: ScannablePackage): string | null {
  // A version is required. Xray matches a coordinate against version ranges, and one with no
  // version silently matches nothing rather than matching every version.
  if (!pkg.version || pkg.version.trim() === "") return null;

  const parsed = pkg.purl ? parsePurl(pkg.purl) : null;
  const ecosystem = (parsed?.type ?? pkg.ecosystem ?? "").toLowerCase();
  const scheme = SCHEMES[ecosystem];
  if (!scheme) return null;

  const version = pkg.version.trim();

  if (scheme === "gav") {
    /*
      Maven is the one coordinate that is not `name:version`: Xray wants group and artifact
      as separate segments. Without a purl there is no reliable way to split a stored name
      into the two, and guessing on the last dot turns `org.apache.commons.io` into a wrong
      group and a wrong artifact -- which matches nothing, silently.
    */
    if (!parsed?.namespace) return null;
    return `gav://${parsed.namespace}:${parsed.name}:${version}`;
  }

  if (scheme === "go") {
    // The Go standard library, which Syft calls `stdlib` (version `1.20.0` or `go1.20.0`),
    // matched only as `github.com/golang/go`.
    if (!parsed?.namespace && (parsed?.name ?? pkg.name) === "stdlib") {
      return `go://github.com/golang/go:${version.replace(/^go/, "")}`;
    }
    // The full module path, which purl splits across namespace and name.
    const module = parsed?.namespace ? `${parsed.namespace}/${parsed.name}` : (parsed?.name ?? pkg.name);
    return `go://${module}:${version}`;
  }

  if (scheme === "deb") {
    /*
      `deb://<distro>:<code name>:<source package>:<version>`, e.g.
      `deb://ubuntu:jammy:openssl:3.0.2-0ubuntu1`. The source package, because binary names
      matched only sometimes (`libssl3` did, `libcurl4` and `bind9-libs` did not). Syft
      gives the source in the `upstream` qualifier, written `name` or `name@version`, and
      leaves it out when it equals the binary name. The epoch stays in the version: without
      it bind9 drew 151 findings instead of 47, the extra ones for versions it is not.
    */
    const release = debRelease(parsed?.qualifiers.distro);
    if (!release) return null;
    const upstream = parsed?.qualifiers.upstream?.trim();
    const [sourceName, sourceVersion] = upstream ? upstream.split("@") : [];
    const name = sourceName || parsed?.name || pkg.name;
    return `deb://${release}:${name}:${sourceVersion?.trim() || version}`;
  }

  if (scheme === "rpm") {
    /*
      `rpm://<major release>:<name>:<epoch>:<version-release>`, e.g.
      `rpm://8:openssl:1:1.1.1k-4.el8`. Binary names work here. Syft may give the epoch as
      a qualifier instead of in the version; it is added back, because without it Xray
      compares against epoch 0 and reports fixed versions as affected.
    */
    const release = rpmRelease(parsed?.qualifiers.distro);
    if (!release) return null;
    const epoch = parsed?.qualifiers.epoch?.trim();
    const full = epoch && !version.includes(":") ? `${epoch}:${version}` : version;
    return `rpm://${release}:${parsed?.name ?? pkg.name}:${full}`;
  }

  if (scheme === "cpp") {
    /*
      A program found as a plain file, not installed by a package manager: `cpp://nodejs:16.13.0`.
      Only names proven to match are sent, and only real version numbers - Syft also records
      vendored sources by commit hash, which Xray cannot compare.
    */
    const binary = BINARY_NAMES[(parsed?.name ?? pkg.name).toLowerCase()];
    if (!binary || !/^\d+\.\d+/.test(version)) return null;
    return `cpp://${binary}:${version}`;
  }

  if (scheme === "swift") {
    // The full repository path: `swift://github.com/apple/swift-nio:2.29.0`.
    if (!parsed?.namespace) return null;
    return `swift://${parsed.namespace}/${parsed.name}:${version}`;
  }

  if (scheme === "pypi") {
    // `flask_cors` matched nothing; `flask-cors` and `Flask-Cors` both did.
    return `pypi://${(parsed?.name ?? pkg.name).replace(/_/g, "-")}:${version}`;
  }

  if (scheme === "alpine") {
    /*
      `alpine://<release>:<name>:<version>`.

      Confirmed, unlike most of this table: an SBOM this platform exported was enriched by a
      real Xray, and came back carrying that server's own identifiers for the packages it
      recognised -- `alpine://3.18:libssl3:3.1.4-r5`,
      `alpine://3.18:libstdc++:12.2.1_git20220924-r10`.

      Two things that shape is not, and this module had both wrong. It is not the bare
      `alpine://<name>:<version>` that every other single-segment ecosystem uses, which is
      what "inferred from the pattern" produced and which matches nothing at all. And unlike
      Debian it carries no distribution name -- what it carries is the release, to two
      components, so the `alpine-3.18.6` Syft writes becomes `3.18`.

      `edge` is a release of its own and matched. A package whose release cannot be read is
      not submitted: sent under a release Xray does not know, it is
      matched against nothing and comes back looking exactly like a package that was checked
      and found clean.
    */
    const release = alpineRelease(parsed?.qualifiers.distro);
    if (!release) return null;
    return `alpine://${release}:${parsed?.name ?? pkg.name}:${version}`;
  }

  if (scheme === "composer") {
    // `vendor/package`, as the proven `composer://guzzlehttp/guzzle:6.5.0`. The package name
    // alone matches nothing.
    if (!parsed?.namespace) return null;
    return `composer://${parsed.namespace}/${parsed.name}:${version}`;
  }

  if (scheme === "npm") {
    // Scoped packages keep their `@scope/name` form; purl percent-encodes the `@`.
    const name = parsed?.namespace ? `${parsed.namespace}/${parsed.name}` : (parsed?.name ?? pkg.name);
    return `npm://${name}:${version}`;
  }

  const name = parsed?.name ?? pkg.name;
  return `${scheme}://${name}:${version}`;
}

/** The ecosystems this module can express at all. Anything else is never assessed by Xray. */
export function mappableEcosystems(): string[] {
  return Object.keys(SCHEMES).sort();
}

/**
 * A package with a vulnerability published late in 2026: a server that knows the old flaws below
 * but not this one has stopped updating. Replace it with a newer one now and then.
 */
export const XRAY_RECENT_CONTROL = {
  coordinate: "gav://org.apache.tomcat.embed:tomcat-embed-core:11.0.29",
  label: "tomcat-embed-core 11.0.29",
  vulnerabilityId: "CVE-2026-133325",
} as const;

/**
 * Known-vulnerable packages, one per ecosystem, used to ask a specific Xray deployment what
 * it actually covers.
 *
 * This is the manual database-health check from the original investigation - Log4Shell and a
 * vulnerable lodash - generalised into something the platform performs for itself. Each entry
 * is a package with long-standing, widely published advisories, chosen so that "no findings"
 * is far more likely to mean "this ecosystem is not covered" than "this version is fine".
 *
 * It is a heuristic and is presented as one: the admin screen names the canary it used, so an
 * administrator who disagrees can see exactly what was asked.
 */
export const XRAY_CANARIES: ReadonlyArray<{
  ecosystem: string;
  coordinate: string;
  /** What it is, for the admin screen. */
  label: string;
}> = [
  // Every coordinate here drew findings from a live Xray (3.150) on 2026-12-15.
  { ecosystem: "maven", coordinate: "gav://org.apache.logging.log4j:log4j-core:2.14.1", label: "log4j-core 2.14.1 (Log4Shell)" },
  { ecosystem: "npm", coordinate: "npm://axios:0.21.4", label: "axios 0.21.4" },
  { ecosystem: "pypi", coordinate: "pypi://django:2.2.0", label: "django 2.2.0" },
  { ecosystem: "golang", coordinate: "go://golang.org/x/text:v0.3.0", label: "golang.org/x/text v0.3.0" },
  { ecosystem: "nuget", coordinate: "nuget://Newtonsoft.Json:12.0.2", label: "Newtonsoft.Json 12.0.2" },
  { ecosystem: "gem", coordinate: "rubygems://rack:2.0.7", label: "rack 2.0.7" },
  { ecosystem: "composer", coordinate: "composer://guzzlehttp/guzzle:6.5.0", label: "guzzlehttp/guzzle 6.5.0" },
  { ecosystem: "cargo", coordinate: "cargo://time:0.1.44", label: "time 0.1.44" },
  { ecosystem: "conan", coordinate: "conan://openssl:1.1.1k", label: "openssl 1.1.1k (Conan)" },
  { ecosystem: "pub", coordinate: "pub://http:0.12.2", label: "http 0.12.2 (Dart)" },
  { ecosystem: "swift", coordinate: "swift://github.com/apple/swift-nio:2.29.0", label: "swift-nio 2.29.0" },
  /*
    The operating-system canaries, and the reason this probe exists at all: OS packages are
    most of an image, and an Xray that returns nothing for them is not saying they are safe.
  */
  { ecosystem: "deb", coordinate: "deb://debian:buster:openssl:1.1.1n-0+deb10u3", label: "openssl 1.1.1n on Debian 10" },
  { ecosystem: "rpm", coordinate: "rpm://8:openssl:1:1.1.1k-4.el8", label: "openssl 1.1.1k on RHEL 8" },
  { ecosystem: "apk", coordinate: "alpine://3.18:libssl3:3.1.4-r5", label: "libssl3 3.1.4-r5 on Alpine 3.18" },
  { ecosystem: "generic", coordinate: "cpp://openssl:1.1.1k", label: "openssl 1.1.1k found as a program file" },
];
