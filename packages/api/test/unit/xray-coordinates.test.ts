import { describe, expect, it } from "vitest";
import type { ScannablePackage } from "../../src/services/scanner/grype-output.js";
import {
  mappableEcosystems,
  parsePurl,
  toXrayCoordinate,
  XRAY_CANARIES,
} from "../../src/services/scanner/xray-coordinates.js";

/**
 * Rewriting packages into Xray's coordinate form.
 *
 * The failure this guards against is not a crash - it is a coordinate that is *plausible and
 * wrong*. Xray answers an unrecognised identifier the same way it answers a clean package:
 * with no findings. So a mistake here does not surface as an error, it surfaces as an estate
 * that looks safe.
 *
 * That is why `null` is asserted as carefully as the successful mappings. Null means "cannot
 * be expressed, do not submit, record as unassessed"; anything that quietly became a string
 * instead would be submitted, come back empty, and be filed as checked.
 */

function pkg(over: Partial<ScannablePackage> = {}): ScannablePackage {
  return {
    componentId: 1,
    name: "lodash",
    version: "4.17.15",
    purl: "pkg:npm/lodash@4.17.15",
    ecosystem: "npm",
    ...over,
  };
}

describe("parsing a purl", () => {
  it("splits namespace, name and version", () => {
    expect(parsePurl("pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1")).toEqual({
      type: "maven",
      namespace: "org.apache.logging.log4j",
      name: "log4j-core",
      version: "2.14.1",
      qualifiers: {},
    });
  });

  it("keeps a multi-segment namespace whole, as Go modules need", () => {
    expect(parsePurl("pkg:golang/github.com/gin-gonic/gin@v1.9.0")).toEqual({
      type: "golang",
      namespace: "github.com/gin-gonic",
      name: "gin",
      version: "v1.9.0",
      qualifiers: {},
    });
  });

  it("keeps qualifiers, because deb and rpm identifiers need the architecture", () => {
    const parsed = parsePurl("pkg:deb/debian/openssl@1.1.1n-0+deb10u3?distro=debian-10&arch=amd64");
    expect(parsed).toEqual({
      type: "deb",
      namespace: "debian",
      name: "openssl",
      version: "1.1.1n-0+deb10u3",
      qualifiers: { distro: "debian-10", arch: "amd64" },
    });
  });

  it("percent-decodes a scoped npm name", () => {
    expect(parsePurl("pkg:npm/%40isaacs/cliui@8.0.2")).toMatchObject({
      namespace: "@isaacs",
      name: "cliui",
    });
  });

  it("returns null for anything that is not a purl", () => {
    expect(parsePurl("lodash@4.17.15")).toBeNull();
    expect(parsePurl("pkg:npm")).toBeNull();
    expect(parsePurl("")).toBeNull();
  });
});

describe("mapping a package to an Xray coordinate", () => {
  it("maps the two ecosystems verified against a real Xray", () => {
    // Both confirmed to return findings during the manual investigation, so these two are
    // the closest thing to ground truth this file has.
    expect(toXrayCoordinate(pkg())).toBe("npm://lodash:4.17.15");
    expect(
      toXrayCoordinate(
        pkg({
          name: "log4j-core",
          version: "2.14.1",
          ecosystem: "maven",
          purl: "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1",
        }),
      ),
    ).toBe("gav://org.apache.logging.log4j:log4j-core:2.14.1");
  });

  it("keeps an npm scope on the name", () => {
    expect(
      toXrayCoordinate(pkg({ name: "cliui", purl: "pkg:npm/%40isaacs/cliui@8.0.2", version: "8.0.2" })),
    ).toBe("npm://@isaacs/cliui:8.0.2");
  });

  it("rebuilds the full Go module path", () => {
    expect(
      toXrayCoordinate(
        pkg({ ecosystem: "golang", name: "text", version: "v0.3.0", purl: "pkg:golang/golang.org/x/text@v0.3.0" }),
      ),
    ).toBe("go://golang.org/x/text:v0.3.0");
  });

  it("writes Debian packages by code name and source package", () => {
    // Proven forms: `deb://debian:buster:openssl:...`; the binary name matched only sometimes.
    expect(
      toXrayCoordinate(
        pkg({
          ecosystem: "deb",
          name: "libssl3",
          version: "3.0.11-1~deb12u2",
          purl: "pkg:deb/debian/libssl3@3.0.11-1~deb12u2?arch=amd64&distro=debian-12.11&upstream=openssl",
        }),
      ),
    ).toBe("deb://debian:bookworm:openssl:3.0.11-1~deb12u2");
    // No upstream qualifier: Syft leaves it out when the source name equals the binary name.
    expect(
      toXrayCoordinate(
        pkg({
          ecosystem: "deb",
          name: "openssl",
          version: "1.1.1n-0+deb10u3",
          purl: "pkg:deb/debian/openssl@1.1.1n-0+deb10u3?distro=debian-10&arch=amd64",
        }),
      ),
    ).toBe("deb://debian:buster:openssl:1.1.1n-0+deb10u3");
  });

  it("takes the source version when Syft gives one, and keeps the epoch", () => {
    expect(
      toXrayCoordinate(
        pkg({
          ecosystem: "deb",
          name: "bind9-libs",
          version: "1:9.18.19-1~deb12u1",
          purl: "pkg:deb/debian/bind9-libs@1%3A9.18.19-1~deb12u1?distro=debian-12&upstream=bind9%401%3A9.18.19-1~deb12u1",
        }),
      ),
    ).toBe("deb://debian:bookworm:bind9:1:9.18.19-1~deb12u1");
  });

  it("falls back to the Debian release number for a release newer than the table", () => {
    expect(
      toXrayCoordinate(
        pkg({ ecosystem: "deb", name: "acl", version: "2.3.2", purl: "pkg:deb/debian/acl@2.3.2?distro=debian-15" }),
      ),
    ).toBe("deb://debian:15:acl:2.3.2");
  });

  it("writes Ubuntu packages by code name only, and refuses an unknown Ubuntu release", () => {
    expect(
      toXrayCoordinate(
        pkg({
          ecosystem: "deb",
          name: "libcurl4",
          version: "7.81.0-1ubuntu1",
          purl: "pkg:deb/ubuntu/libcurl4@7.81.0-1ubuntu1?arch=amd64&distro=ubuntu-22.04&upstream=curl",
        }),
      ),
    ).toBe("deb://ubuntu:jammy:curl:7.81.0-1ubuntu1");
    // `ubuntu:22.04` matched nothing, so a release with no known code name is not sent.
    expect(
      toXrayCoordinate(
        pkg({ ecosystem: "deb", name: "acl", version: "2.3.2", purl: "pkg:deb/ubuntu/acl@2.3.2?distro=ubuntu-31.04" }),
      ),
    ).toBeNull();
  });

  it("refuses an OS package with no distribution release rather than guessing one", () => {
    expect(
      toXrayCoordinate(
        pkg({ ecosystem: "deb", name: "openssl", version: "1.1.1n", purl: "pkg:deb/debian/openssl@1.1.1n?arch=amd64" }),
      ),
    ).toBeNull();
    expect(
      toXrayCoordinate(
        pkg({ ecosystem: "rpm", name: "openssl", version: "1.1.1k-4.el8", purl: "pkg:rpm/rhel/openssl@1.1.1k-4.el8" }),
      ),
    ).toBeNull();
  });

  it("writes RPM packages by major release with the epoch", () => {
    expect(
      toXrayCoordinate(
        pkg({
          ecosystem: "rpm",
          name: "openssl-libs",
          version: "1.0.2k-19.amzn2.0.6",
          purl: "pkg:rpm/amzn/openssl-libs@1.0.2k-19.amzn2.0.6?arch=x86_64&epoch=1&distro=amzn-2",
        }),
      ),
    ).toBe("rpm://2:openssl-libs:1:1.0.2k-19.amzn2.0.6");
    // Epoch already in the version: not added twice.
    expect(
      toXrayCoordinate(
        pkg({
          ecosystem: "rpm",
          name: "openssl",
          version: "1:1.1.1k-4.el8",
          purl: "pkg:rpm/rhel/openssl@1.1.1k-4.el8?arch=x86_64&epoch=1&distro=rhel-8.9",
        }),
      ),
    ).toBe("rpm://8:openssl:1:1.1.1k-4.el8");
    expect(
      toXrayCoordinate(
        pkg({ ecosystem: "rpm", name: "curl", version: "8.0.1-1.amzn2023.0.1", purl: "pkg:rpm/amzn/curl@8.0.1-1.amzn2023.0.1?distro=amzn-2023" }),
      ),
    ).toBe("rpm://2023:curl:8.0.1-1.amzn2023.0.1");
  });

  it("refuses RPM distributions Xray did not recognise", () => {
    for (const distro of ["fedora-39", "photon-3.0", "mariner-2.0"]) {
      expect(
        toXrayCoordinate(pkg({ ecosystem: "rpm", name: "openssl", version: "1:3.1.1-4", purl: `pkg:rpm/x/openssl@3.1.1-4?distro=${distro}` })),
      ).toBeNull();
    }
  });

  it("uses pypi, and dashes instead of underscores, for Python packages", () => {
    // `pip://` and `flask_cors` matched nothing on a live Xray; `pypi://flask-cors` did.
    expect(
      toXrayCoordinate(
        pkg({ ecosystem: "pypi", name: "django", version: "2.2.0", purl: "pkg:pypi/django@2.2.0" }),
      ),
    ).toBe("pypi://django:2.2.0");
    expect(
      toXrayCoordinate(
        pkg({ ecosystem: "pypi", name: "flask_cors", version: "3.0.8", purl: "pkg:pypi/flask_cors@3.0.8" }),
      ),
    ).toBe("pypi://flask-cors:3.0.8");
  });

  it("uses rubygems for Ruby packages", () => {
    expect(
      toXrayCoordinate(pkg({ ecosystem: "gem", name: "rack", version: "2.0.7", purl: "pkg:gem/rack@2.0.7" })),
    ).toBe("rubygems://rack:2.0.7");
  });

  it("writes the Go standard library as github.com/golang/go", () => {
    expect(
      toXrayCoordinate(pkg({ ecosystem: "golang", name: "stdlib", version: "go1.20.0", purl: "pkg:golang/stdlib@1.20.0" })),
    ).toBe("go://github.com/golang/go:1.20.0");
  });

  it("sends proven programs found as plain files, and nothing else", () => {
    expect(
      toXrayCoordinate(pkg({ ecosystem: "generic", name: "node", version: "16.13.0", purl: "pkg:generic/node@16.13.0" })),
    ).toBe("cpp://nodejs:16.13.0");
    expect(
      toXrayCoordinate(pkg({ ecosystem: "generic", name: "openjdk", version: "11.0.10", purl: "pkg:generic/oracle/openjdk@11.0.10" })),
    ).toBe("cpp://openjdk:11.0.10");
    expect(
      toXrayCoordinate(pkg({ ecosystem: "generic", name: "busybox", version: "1.36.1", purl: "pkg:generic/busybox@1.36.1" })),
    ).toBe("cpp://busybox:1.36.1");
    // PHP under every name Syft gives it (libphp's purl says php), and the 2026-12-20 additions.
    for (const [name, purl] of [
      ["php-cli", "pkg:generic/php-cli@8.3.35"],
      ["php-fpm", "pkg:generic/php-fpm@8.3.35"],
      ["libphp", "pkg:generic/php@8.3.35"],
    ]) {
      expect(toXrayCoordinate(pkg({ ecosystem: "generic", name, version: "8.3.35", purl }))).toBe("cpp://php:8.3.35");
    }
    for (const name of ["httpd", "haproxy", "memcached", "ruby", "erlang"]) {
      expect(toXrayCoordinate(pkg({ ecosystem: "generic", name, version: "2.4.41", purl: `pkg:generic/${name}@2.4.41` }))).toBe(
        `cpp://${name}:2.4.41`,
      );
    }
    // Names Xray matched under no form, or that Syft does not report as files.
    for (const name of ["dotnet", "glibc", "git"]) {
      expect(toXrayCoordinate(pkg({ ecosystem: "generic", name, version: "6.0.0", purl: `pkg:generic/${name}@6.0.0` }))).toBeNull();
    }
    // Unproven name, and a commit hash instead of a version.
    expect(toXrayCoordinate(pkg({ ecosystem: "generic", name: "brotli", version: "1.1.0", purl: "pkg:generic/brotli@1.1.0" }))).toBeNull();
    expect(
      toXrayCoordinate(pkg({ ecosystem: "generic", name: "zlib", version: "6154446fccef", purl: "pkg:generic/zlib@6154446fccef" })),
    ).toBeNull();
  });

  it("writes Conan, Dart and Swift packages", () => {
    expect(toXrayCoordinate(pkg({ ecosystem: "conan", name: "zlib", version: "1.2.11", purl: "pkg:conan/zlib@1.2.11" }))).toBe(
      "conan://zlib:1.2.11",
    );
    expect(toXrayCoordinate(pkg({ ecosystem: "pub", name: "http", version: "0.12.2", purl: "pkg:pub/http@0.12.2" }))).toBe(
      "pub://http:0.12.2",
    );
    expect(
      toXrayCoordinate(pkg({ ecosystem: "swift", name: "swift-nio", version: "2.29.0", purl: "pkg:swift/github.com/apple/swift-nio@2.29.0" })),
    ).toBe("swift://github.com/apple/swift-nio:2.29.0");
  });

  it("refuses maven without a group rather than guessing one", () => {
    /*
      Splitting a stored name on its last dot turns `org.apache.commons.io` into the group
      `org.apache.commons` and the artifact `io`, which is wrong and matches nothing. A
      package that is not submitted is reported as unassessed; a wrongly-submitted one is
      reported as clean.
    */
    expect(toXrayCoordinate(pkg({ ecosystem: "maven", name: "org.apache.commons.io", purl: null }))).toBeNull();
  });

  it("refuses a package with no version", () => {
    // Legal in CycloneDX, and Xray matches coordinates against version ranges - so a
    // versionless one matches nothing rather than matching everything.
    expect(toXrayCoordinate(pkg({ version: null }))).toBeNull();
    expect(toXrayCoordinate(pkg({ version: "   " }))).toBeNull();
  });

  it("refuses an ecosystem it has no coordinate form for", () => {
    // These matched nothing in any form on a live Xray.
    expect(toXrayCoordinate(pkg({ ecosystem: "conda", purl: "pkg:conda/numpy@1.21.0" }))).toBeNull();
    expect(toXrayCoordinate(pkg({ ecosystem: "cocoapods", purl: "pkg:cocoapods/Alamofire@4.0.0" }))).toBeNull();
  });

  it("prefers the purl's type over the stored ecosystem", () => {
    // The purl is the more reliable of the two: the ecosystem column can be derived from a
    // Syft property when no purl exists, and those mappings are lossier.
    expect(
      toXrayCoordinate(pkg({ ecosystem: "generic", purl: "pkg:npm/lodash@4.17.15", name: "lodash" })),
    ).toBe("npm://lodash:4.17.15");
  });
});

describe("Alpine packages, against identifiers a real Xray produced", () => {
  /*
    Every expectation here is copied from a live server rather than from documentation.

    An SBOM this platform exported was enriched by an organisation's own Xray, and the file
    came back listing that server's identifiers for the packages it recognised. Those strings
    are the only direct evidence this repository has of what Xray actually matches on, and
    they disagreed with what this module was generating.

    The bug they exposed is the one the whole module is written to prevent. `alpine` had been
    inferred from the single-segment pattern the other ecosystems use, so every apk package on
    every image was submitted as `alpine://<name>:<version>`, matched nothing, and came back
    indistinguishable from a package that had been checked and found clean. On an Alpine image
    that is most of the component list.
  */

  function apk(name: string, version: string, purl: string): ScannablePackage {
    return pkg({ ecosystem: "apk", name, version, purl });
  }

  it("carries the release, which is what the server keys on", () => {
    expect(
      toXrayCoordinate(
        apk("libssl3", "3.1.4-r5", "pkg:apk/alpine/libssl3@3.1.4-r5?arch=x86_64&distro=alpine-3.18.6"),
      ),
    ).toBe("alpine://3.18:libssl3:3.1.4-r5");
  });

  it("shortens the release to two components, as the server does", () => {
    // Syft records `alpine-3.18.6`; the identifier that came back said `3.18`. Submitting the
    // patch version is submitting a release Xray has no index for.
    expect(
      toXrayCoordinate(
        apk("musl", "1.2.4-r2", "pkg:apk/alpine/musl@1.2.4-r2?arch=x86_64&distro=alpine-3.18.6"),
      ),
    ).toBe("alpine://3.18:musl:1.2.4-r2");
  });

  it("decodes a percent-encoded name", () => {
    // `libstdc++` travels through a purl as `libstdc%2B%2B` and came back from the server
    // decoded. A coordinate still carrying the escapes is a different string entirely.
    expect(
      toXrayCoordinate(
        apk(
          "libstdc++",
          "12.2.1_git20220924-r10",
          "pkg:apk/alpine/libstdc%2B%2B@12.2.1_git20220924-r10?arch=x86_64&distro=alpine-3.18.6",
        ),
      ),
    ).toBe("alpine://3.18:libstdc++:12.2.1_git20220924-r10");
  });

  it("keeps a name that already contains a dash", () => {
    expect(
      toXrayCoordinate(
        apk(
          "busybox-binsh",
          "1.36.1-r5",
          "pkg:apk/alpine/busybox-binsh@1.36.1-r5?arch=x86_64&distro=alpine-3.18.6&upstream=busybox",
        ),
      ),
    ).toBe("alpine://3.18:busybox-binsh:1.36.1-r5");
  });

  it("carries no architecture, unlike deb and rpm", () => {
    // The purl has `arch=x86_64` and the server's identifier does not mention it. Assuming
    // the OS ecosystems share one shape is what produced the original mistake.
    const coordinate = toXrayCoordinate(
      apk("apk-tools", "2.14.0-r2", "pkg:apk/alpine/apk-tools@2.14.0-r2?arch=x86_64&distro=alpine-3.18.6"),
    );
    expect(coordinate).not.toContain("x86_64");
  });

  it("refuses a package whose release cannot be read", () => {
    /*
      Null, not a best guess. A rolling release has no number to submit, and a package with no
      distro qualifier gives nothing to derive one from - in both cases the coordinate would
      match nothing while reporting as assessed.
    */
    expect(toXrayCoordinate(apk("musl", "1.2.4-r2", "pkg:apk/alpine/musl@1.2.4-r2?arch=x86_64"))).toBeNull();
  });

  it("sends edge as a release of its own", () => {
    expect(
      toXrayCoordinate(apk("musl", "1.2.4-r2", "pkg:apk/alpine/musl@1.2.4-r2?arch=x86_64&distro=alpine-edge")),
    ).toBe("alpine://edge:musl:1.2.4-r2");
  });

  it("accepts a release with no distribution name in front of it", () => {
    // Not every producer writes `alpine-`; a bare version is still a release.
    expect(
      toXrayCoordinate(apk("musl", "1.2.4-r2", "pkg:apk/alpine/musl@1.2.4-r2?distro=3.18.6")),
    ).toBe("alpine://3.18:musl:1.2.4-r2");
  });
});

describe("the coverage canaries", () => {
  it("covers every ecosystem that can be mapped", () => {
    /*
      A mappable ecosystem with no canary is one whose coverage can never be established, so
      its results would be trusted without evidence. This test is what keeps the two lists in
      step when a scheme is added later.
    */
    const canaried = new Set(XRAY_CANARIES.map((c) => c.ecosystem));
    const unproven = mappableEcosystems().filter((eco) => !canaried.has(eco));
    expect(unproven).toEqual([]);
  });

  it("uses exactly the coordinates this module produces", () => {
    /*
      A canary in a shape the mapper does not produce proves nothing about what the sweep
      submits (the old Alpine canary did exactly that). So each canary must be what the mapper
      builds for the same package.
    */
    const samples: Record<string, ScannablePackage> = {
      maven: pkg({ ecosystem: "maven", name: "log4j-core", version: "2.14.1", purl: "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1" }),
      npm: pkg({ purl: "pkg:npm/axios@0.21.4", name: "axios", version: "0.21.4" }),
      pypi: pkg({ ecosystem: "pypi", name: "django", version: "2.2.0", purl: "pkg:pypi/django@2.2.0" }),
      golang: pkg({ ecosystem: "golang", name: "text", version: "v0.3.0", purl: "pkg:golang/golang.org/x/text@v0.3.0" }),
      nuget: pkg({ ecosystem: "nuget", name: "Newtonsoft.Json", version: "12.0.2", purl: "pkg:nuget/Newtonsoft.Json@12.0.2" }),
      gem: pkg({ ecosystem: "gem", name: "rack", version: "2.0.7", purl: "pkg:gem/rack@2.0.7" }),
      composer: pkg({ ecosystem: "composer", name: "guzzle", version: "6.5.0", purl: "pkg:composer/guzzlehttp/guzzle@6.5.0" }),
      cargo: pkg({ ecosystem: "cargo", name: "time", version: "0.1.44", purl: "pkg:cargo/time@0.1.44" }),
      conan: pkg({ ecosystem: "conan", name: "openssl", version: "1.1.1k", purl: "pkg:conan/openssl@1.1.1k" }),
      pub: pkg({ ecosystem: "pub", name: "http", version: "0.12.2", purl: "pkg:pub/http@0.12.2" }),
      swift: pkg({ ecosystem: "swift", name: "swift-nio", version: "2.29.0", purl: "pkg:swift/github.com/apple/swift-nio@2.29.0" }),
      deb: pkg({ ecosystem: "deb", name: "openssl", version: "1.1.1n-0+deb10u3", purl: "pkg:deb/debian/openssl@1.1.1n-0%2Bdeb10u3?arch=amd64&distro=debian-10" }),
      rpm: pkg({ ecosystem: "rpm", name: "openssl", version: "1.1.1k-4.el8", purl: "pkg:rpm/rhel/openssl@1.1.1k-4.el8?arch=x86_64&epoch=1&distro=rhel-8.9" }),
      apk: pkg({ ecosystem: "apk", name: "libssl3", version: "3.1.4-r5", purl: "pkg:apk/alpine/libssl3@3.1.4-r5?arch=x86_64&distro=alpine-3.18.6" }),
      generic: pkg({ ecosystem: "generic", name: "openssl", version: "1.1.1k", purl: "pkg:generic/openssl@1.1.1k" }),
    };
    expect(Object.keys(samples).sort()).toEqual(XRAY_CANARIES.map((c) => c.ecosystem).sort());
    for (const canary of XRAY_CANARIES) {
      expect(toXrayCoordinate(samples[canary.ecosystem]!)).toBe(canary.coordinate);
    }
  });

  it("includes the operating-system ecosystems, which are the point", () => {
    const ecosystems = XRAY_CANARIES.map((c) => c.ecosystem);
    // Two thirds of a container image's components are OS packages. If these are not probed,
    // the base-image half of every dashboard is being reported without evidence.
    expect(ecosystems).toContain("deb");
    expect(ecosystems).toContain("rpm");
    expect(ecosystems).toContain("apk");
  });
});
