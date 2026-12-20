#!/usr/bin/env python3
"""
Ask a JFrog Xray server which package name formats it understands.

The SBOM platform checks packages against Xray by sending their names in Xray's own format
(for example gav://group:artifact:version). For some package types the right format is not
documented clearly - Debian, Ubuntu and RPM operating-system packages above all. This script
tries several candidate formats per package type and reports which ones Xray recognises.

What it sends to Xray: only well-known PUBLIC packages with published vulnerabilities
(log4j-core 2.14.1, old openssl builds and the like), and a few public CVE ids. Nothing from
your builds, projects or SBOMs.

What it prints: Xray's version, which formats matched, and package ids Xray itself returned
for public CVEs. The server address and the token are never printed or saved, so the output
can be shared as it is.

Needs Python 3.8+ and nothing else.

Usage:
    python xray-probe.py --url https://artifactory.example.com
    python xray-probe.py --url https://artifactory.example.com --user svc-sbom
    python xray-probe.py --url https://... --ca-file corp-root.pem --report xray-probe.json
    python xray-probe.py --url https://... --round 1     # the first round again
    python xray-probe.py --url https://... --round 3     # PHP and other compiled-in programs

Round 2 is the default. It also sends two large scan requests (1,000 and 5,000 made-up
package names that cannot exist) to see how much one request may hold; --skip-batch leaves
that out.

The token is read from the XRAY_TOKEN environment variable, or asked for without echo.
It is never taken on the command line, where it would end up in shell history.
With --user, the user name and token are sent as Basic authentication (what the platform
uses). Without it, the token is sent as a Bearer access token.
"""

import argparse
import base64
import getpass
import json
import os
import ssl
import sys
import time
import urllib.error
import urllib.request

# ---------------------------------------------------------------------------------------------
# What is tried. Each package type has one or more public, known-vulnerable packages, each
# written in every candidate format. A format "works" when Xray reports vulnerabilities for it.
# No findings means "not recognised OR not vulnerable", so each type uses packages with many
# long-published advisories to make the second case unlikely.
# ---------------------------------------------------------------------------------------------

CANDIDATES = {
    # Formats the platform uses today and believes correct.
    "maven": [
        ("gav://org.apache.logging.log4j:log4j-core:2.14.1", "platform today"),
    ],
    "npm": [
        ("npm://lodash:4.17.15", "platform today"),
        ("npm://axios:0.21.4", "platform today"),
    ],
    "go": [
        ("go://golang.org/x/text:v0.3.0", "platform today"),
        ("go://golang.org/x/text:0.3.0", "without the v"),
        ("go://github.com/gin-gonic/gin:v1.6.0", "platform today"),
    ],
    "nuget": [
        ("nuget://Newtonsoft.Json:12.0.2", "platform today"),
        ("nuget://newtonsoft.json:12.0.2", "lower case"),
    ],
    "composer": [
        ("composer://guzzlehttp/guzzle:6.5.0", "platform today"),
    ],
    "cargo": [
        ("cargo://time:0.1.44", "platform today"),
        ("cargo://smallvec:1.6.0", "platform today"),
    ],
    # Formats that are probably wrong today.
    "python": [
        ("pip://django:2.2.0", "platform today"),
        ("pypi://django:2.2.0", "JFrog docs and CLI"),
        ("pypi://Django:2.2.0", "JFrog docs, capitalised"),
    ],
    "ruby": [
        ("gem://rack:2.0.7", "platform today"),
        ("rubygems://rack:2.0.7", "JFrog docs and CLI"),
    ],
    # Operating-system packages. Syft records binary package names (libssl1.1), Xray's examples
    # use both binary and source names, so both are tried.
    "debian": [
        ("deb://amd64:openssl:1.1.1n-0+deb10u3", "platform today (architecture)"),
        ("deb://debian:buster:openssl:1.1.1n-0+deb10u3", "JFrog docs (codename)"),
        ("deb://debian:10:openssl:1.1.1n-0+deb10u3", "JFrog issue (release number)"),
        ("deb://debian:buster:libssl1.1:1.1.1n-0+deb10u3", "codename, binary package"),
        ("deb://debian:10:libssl1.1:1.1.1n-0+deb10u3", "release number, binary package"),
        ("deb://buster:amd64:openssl:1.1.1n-0+deb10u3", "old example (dist:arch)"),
        ("deb://debian:buster:amd64:openssl:1.1.1n-0+deb10u3", "codename and architecture"),
    ],
    "ubuntu": [
        ("deb://amd64:openssl:3.0.2-0ubuntu1", "platform today (architecture)"),
        ("deb://ubuntu:jammy:openssl:3.0.2-0ubuntu1", "codename"),
        ("deb://ubuntu:22.04:openssl:3.0.2-0ubuntu1", "release number"),
        ("deb://ubuntu:jammy:libssl3:3.0.2-0ubuntu1", "codename, binary package"),
        ("deb://ubuntu:22.04:libssl3:3.0.2-0ubuntu1", "release number, binary package"),
        ("deb://jammy:amd64:openssl:3.0.2-0ubuntu1", "old example (dist:arch)"),
    ],
    "rpm (RHEL 8 family)": [
        ("rpm://x86_64:openssl:1.1.1k-4.el8", "platform today (architecture)"),
        ("rpm://8:openssl:1:1.1.1k-4.el8", "JFrog docs (major release), with epoch"),
        ("rpm://8:openssl:1.1.1k-4.el8", "major release, no epoch"),
        ("rpm://8:openssl-libs:1:1.1.1k-4.el8", "major release, binary package, epoch"),
        ("rpm://el8:openssl:1:1.1.1k-4.el8", "el8, with epoch"),
        ("rpm://el8:x86_64:openssl:1.1.1k-4.el8", "old example (dist:arch)"),
    ],
    "rpm (Amazon Linux 2)": [
        ("rpm://2:openssl-libs:1:1.0.2k-19.amzn2.0.6", "major release, epoch"),
        ("rpm://2:openssl:1:1.0.2k-19.amzn2.0.6", "major release, source name, epoch"),
        ("rpm://amzn2:openssl-libs:1:1.0.2k-19.amzn2.0.6", "amzn2, epoch"),
    ],
    "alpine": [
        ("alpine://3.18:libssl3:3.1.4-r5", "platform today (seen working)"),
        ("alpine://3.18.6:libssl3:3.1.4-r5", "full release"),
        ("alpine://libssl3:3.1.4-r5", "no release"),
    ],
    # Types the platform does not send to Xray yet. JFrog's docs list their prefixes.
    "conan (C/C++)": [
        ("conan://openssl:1.1.1k", "JFrog docs"),
        ("conan://zlib:1.2.11", "JFrog docs"),
    ],
    "conda": [
        ("conda://openssl:1.1.1k", "JFrog docs"),
        ("conda://pillow:8.0.0", "JFrog docs"),
    ],
    "cocoapods (iOS)": [
        ("cocoapods://AFNetworking:2.5.1", "JFrog docs"),
    ],
    "swift": [
        ("swift://github.com/apple/swift-nio:2.29.0", "full repository path"),
        ("swift://apple/swift-nio:2.29.0", "owner/name"),
        ("swift://swift-nio:2.29.0", "name only"),
    ],
    "pub (Dart/Flutter)": [
        ("pub://http:0.12.2", "JFrog docs"),
    ],
    "hex (Elixir/Erlang)": [
        ("hex://plug:1.3.0", "JFrog docs"),
        ("hex://phoenix:1.0.0", "JFrog docs"),
    ],
    "cran (R)": [
        ("cran://commonmark:1.7", "JFrog docs"),
    ],
    "bower": [
        ("bower://jquery:1.8.0", "JFrog docs"),
    ],
    "cpp (native C/C++)": [
        ("cpp://openssl:openssl:1.1.1k", "JFrog docs (vendor:name:version)"),
        ("cpp://openssl:1.1.1k", "JFrog docs (name:version)"),
    ],
}

# ---------------------------------------------------------------------------------------------
# Round 2 (the default). Round 1 settled the basic forms. This round checks what decides how
# many real packages are covered: other distribution releases, other RPM families, how names
# and versions are written, the language runtimes and tools Syft finds as plain binaries, and
# how large one scan request may be.
# ---------------------------------------------------------------------------------------------

ROUND2 = {
    # Every Debian release in use, by code name (round 1 proved code names work).
    "debian releases": [
        ("deb://debian:stretch:openssl:1.1.0l-1~deb9u1", "Debian 9 stretch"),
        ("deb://debian:bullseye:openssl:1.1.1n-0+deb11u3", "Debian 11 bullseye"),
        ("deb://debian:bookworm:openssl:3.0.11-1~deb12u2", "Debian 12 bookworm"),
        ("deb://debian:bookworm:libssl3:3.0.11-1~deb12u2", "Debian 12, binary name"),
        ("deb://debian:12:openssl:3.0.11-1~deb12u2", "Debian 12, release number"),
        ("deb://debian:trixie:libxml2:2.9.14+dfsg-1.3", "Debian 13 trixie"),
        ("deb://debian:bookworm:libxml2:2.9.14+dfsg-1.3~deb12u1", "Debian 12, libxml2"),
    ],
    # Debian versions with an epoch ("1:") or a rebuild suffix ("+b1"), as Syft records them.
    "debian versions": [
        ("deb://debian:bookworm:bind9:1:9.18.19-1~deb12u1", "epoch kept"),
        ("deb://debian:bookworm:bind9:9.18.19-1~deb12u1", "epoch dropped"),
        ("deb://debian:bookworm:bind9-libs:1:9.18.19-1~deb12u1", "binary name, epoch kept"),
        ("deb://debian:bookworm:openssl:3.0.11-1~deb12u2+b1", "rebuild suffix kept"),
    ],
    # Every Ubuntu LTS. Round 1: only code name + source name worked on 22.04.
    "ubuntu releases": [
        ("deb://ubuntu:bionic:openssl:1.1.1-1ubuntu2.1~18.04.20", "18.04 bionic"),
        ("deb://ubuntu:focal:openssl:1.1.1f-1ubuntu2", "20.04 focal"),
        ("deb://ubuntu:noble:openssl:3.0.13-0ubuntu3", "24.04 noble"),
        ("deb://ubuntu:jammy:curl:7.81.0-1ubuntu1", "22.04, binary name = source name"),
        ("deb://ubuntu:jammy:libcurl4:7.81.0-1ubuntu1", "22.04, binary name differs"),
        ("deb://ubuntu:jammy:libssl3:3.0.2-0ubuntu1.10", "22.04, binary name, later update"),
        ("deb://ubuntu:jammy:openssl:3.0.2-0ubuntu1.10", "22.04, source name, later update"),
    ],
    # RHEL-family releases by major number (round 1 proved "8").
    "rpm releases": [
        ("rpm://7:openssl:1:1.0.2k-19.el7", "RHEL/CentOS 7"),
        ("rpm://9:openssl:1:3.0.1-41.el9_0", "RHEL/Rocky/Alma 9"),
        ("rpm://9:openssl-libs:1:3.0.1-41.el9_0", "9, binary name"),
        ("rpm://8:openssl:1:1.1.1k-4.el8", "8 again, for comparison"),
        ("rpm://8:openssl:1.1.1k-4.el8", "8 without epoch, for comparison"),
    ],
    # Other RPM-based families. A bare number may mean RHEL only, so named forms are tried too.
    "rpm other families": [
        ("rpm://2023:openssl-libs:1:3.0.8-1.amzn2023.0.1", "Amazon Linux 2023"),
        ("rpm://amzn:2023:openssl-libs:1:3.0.8-1.amzn2023.0.1", "Amazon Linux 2023, named"),
        ("rpm://39:openssl:1:3.1.1-4.fc39", "Fedora 39"),
        ("rpm://fedora:39:openssl:1:3.1.1-4.fc39", "Fedora 39, named"),
        ("rpm://8:openssl:1:1.1.1k-4.0.1.el8", "Oracle Linux 8 version"),
        ("rpm://oraclelinux:8:openssl:1:1.1.1k-4.0.1.el8", "Oracle Linux 8, named"),
        ("rpm://15:libopenssl1_1:1.1.1d-11.20.1", "SUSE 15"),
        ("rpm://sles:15:libopenssl1_1:1.1.1d-11.20.1", "SUSE 15, named"),
        ("rpm://3.0:openssl:1.1.1k-1.ph3", "Photon OS 3"),
        ("rpm://2.0:openssl:1.1.1k-1.cm2", "CBL-Mariner 2"),
        ("rpm://2023:curl:8.0.1-1.amzn2023.0.1", "Amazon Linux 2023, curl"),
        ("rpm://2:java-17-amazon-corretto-headless:1:17.0.1+12-1.amzn2", "Amazon Linux 2, Corretto Java"),
        ("rpm://2023:java-17-amazon-corretto-headless:1:17.0.6+10-1.amzn2023.1", "Amazon Linux 2023, Corretto Java"),
    ],
    # Alpine releases (round 1: "3.18" works, "3.18.6" does not).
    "alpine releases": [
        ("alpine://3.12:openssl:1.1.1g-r0", "3.12"),
        ("alpine://3.16:libssl1.1:1.1.1q-r0", "3.16"),
        ("alpine://3.19:libssl3:3.1.4-r2", "3.19"),
        ("alpine://3.20:libxml2:2.12.6-r0", "3.20"),
        ("alpine://3.21:libssl3:3.3.2-r4", "3.21"),
        ("alpine://edge:libssl3:3.1.4-r2", "edge"),
        ("alpine://3.18:openssl:3.1.4-r5", "3.18, source name"),
    ],
    # How names are written for language packages.
    "names": [
        ("npm://npm:6.14.0", "npm itself, bundled in Node images"),
        ("gav://org.springframework:spring-web:5.3.0", "Maven, Spring"),
        ("gav://org.apache.tomcat.embed:tomcat-embed-core:9.0.30", "Maven, embedded Tomcat"),
        ("npm://@babel/traverse:7.22.0", "npm scoped package"),
        ("pypi://flask-cors:3.0.8", "Python, dash (purl form)"),
        ("pypi://Flask-Cors:3.0.8", "Python, as published"),
        ("pypi://flask_cors:3.0.8", "Python, underscore"),
        ("pypi://PyYAML:5.3", "Python, mixed case"),
        ("pypi://pyyaml:5.3", "Python, lower case"),
        ("go://github.com/dgrijalva/jwt-go:v3.2.0+incompatible", "Go +incompatible"),
        ("go://github.com/dgrijalva/jwt-go:v3.2.0", "Go, suffix dropped"),
        ("rubygems://nokogiri:1.13.0", "Ruby gem"),
        ("rubygems://nokogiri:1.13.0-x86_64-linux", "Ruby gem, platform suffix"),
        ("gav://com.fasterxml.jackson.core:jackson-databind:2.9.8", "Maven, second check"),
    ],
    # The Go standard library is in every Go program. Syft calls it "stdlib".
    "go standard library": [
        ("go://stdlib:1.20.0", "stdlib"),
        ("go://stdlib:v1.20.0", "stdlib with v"),
        ("go://github.com/golang/go:1.20.0", "github.com/golang/go"),
        ("go://github.com/golang/go:v1.20.0", "github.com/golang/go with v"),
        ("go://go:1.20.0", "go"),
    ],
    # Runtimes and tools Syft finds as plain files (not installed by a package manager), e.g.
    # Node, Python or Java copied into an image. Round 1: cpp://openssl:1.1.1k worked.
    "runtimes and binaries": [
        ("cpp://node:16.13.0", "Node.js as node"),
        ("cpp://nodejs:16.13.0", "Node.js as nodejs"),
        ("generic://node:16.13.0", "Node.js, generic"),
        ("cpp://nodejs:node:16.13.0", "Node.js, vendor:name"),
        ("npm://node:16.13.0", "Node.js as an npm name"),
        ("cpp://python:3.8.0", "Python runtime"),
        ("cpp://cpython:3.8.0", "Python runtime as cpython"),
        ("generic://python:3.8.0", "Python runtime, generic"),
        ("cpp://openjdk:11.0.10", "Java runtime"),
        ("cpp://oracle:openjdk:11.0.10", "Java runtime, vendor:name"),
        ("cpp://java:11.0.10", "Java runtime as java"),
        ("cpp://jdk:11.0.10", "Java runtime as jdk"),
        ("cpp://temurin:11.0.10", "Java runtime as temurin"),
        ("generic://openjdk:11.0.10", "Java runtime, generic"),
        ("cpp://curl:7.68.0", "curl"),
        ("cpp://nginx:1.18.0", "nginx"),
        ("cpp://busybox:1.31.1", "busybox"),
        ("cpp://redis:6.0.0", "redis"),
        ("cpp://postgresql:12.0", "PostgreSQL"),
        ("cpp://sqlite:3.31.0", "SQLite"),
        ("cpp://zlib:1.2.11", "zlib"),
        ("generic://openssl:1.1.1k", "openssl, generic"),
    ],
    # Round 1 found nothing for these; one more package each, to tell "unsupported" from
    # "unlucky choice".
    "second chance": [
        ("conda://numpy:1.21.0", "conda"),
        ("conda://conda-forge:openssl:1.1.1k", "conda, with channel"),
        ("cocoapods://Alamofire:4.0.0", "CocoaPods"),
        ("hex://plug:1.10.0", "hex"),
        ("cran://readxl:1.3.0", "CRAN"),
        ("bower://angular:1.5.0", "Bower"),
        ("swift://github.com/vapor/vapor:4.0.0", "Swift, second package"),
        ("pub://dio:4.0.0", "pub, second package"),
    ],
}

# Round 3: programs compiled into images that the platform does not send to Xray yet (PHP
# above all), each under the names Syft gives them and the names Xray might use. Old versions
# with many published advisories, so "0" means "name not recognised".
ROUND3 = {
    "php (old version)": [
        ("cpp://php:7.4.3", "php"),
        ("cpp://php:php:7.4.3", "vendor:name"),
        ("cpp://php-cli:7.4.3", "Syft's name for the php program"),
        ("cpp://php-fpm:7.4.3", "Syft's name for php-fpm"),
        ("cpp://libphp:7.4.3", "Syft's name for the Apache module"),
        ("generic://php:7.4.3", "generic"),
    ],
    "apache httpd": [
        ("cpp://httpd:2.4.41", "Syft's name"),
        ("cpp://apache:http_server:2.4.41", "vendor:name as in NVD"),
        ("cpp://http_server:2.4.41", "NVD product name"),
        ("cpp://apache2:2.4.41", "Debian's name"),
    ],
    "ruby runtime": [("cpp://ruby:2.7.0", "ruby")],
    "perl runtime": [("cpp://perl:5.30.0", "perl")],
    "haproxy": [("cpp://haproxy:2.0.0", "haproxy")],
    "memcached": [("cpp://memcached:1.5.0", "memcached")],
    "mysql / mariadb": [
        ("cpp://mysql:8.0.20", "mysql"),
        ("cpp://mariadb:10.4.0", "mariadb"),
    ],
    "erlang/otp": [
        ("cpp://erlang:23.0", "erlang"),
        ("cpp://erlang/otp:23.0", "erlang/otp"),
        ("cpp://otp:23.0", "otp"),
    ],
    ".net runtime": [
        ("cpp://dotnet:6.0.0", "dotnet"),
        ("cpp://.net:6.0.0", ".net"),
        ("nuget://Microsoft.NETCore.App:6.0.0", "runtime as a NuGet name"),
        ("cpp://aspnetcore:6.0.0", "aspnetcore"),
    ],
    "bash / glibc / git": [
        ("cpp://bash:4.4", "bash"),
        ("cpp://glibc:2.31", "glibc"),
        ("cpp://git:2.25.0", "git"),
    ],
}

# Round 3, part two: does Xray already know the PHP flaws fixed on 17 December 2026? PHP
# versions just below the fixes, under every name, and the five critical CVEs to look for.
FRESH_PHP = [
    "cpp://php:8.3.35", "cpp://php:php:8.3.35", "cpp://php-cli:8.3.35",
    "cpp://php:8.4.11", "cpp://php:php:8.4.11",
]
FRESH_PHP_CVES = ["CVE-2026-151070", "CVE-2026-128988", "CVE-2026-151113", "CVE-2026-150630", "CVE-2026-150691"]

# Packages for the request-size test: names that cannot exist, so they find nothing and say
# nothing about anyone. Two known-vulnerable packages ride along to show the scan still works.
BATCH_SIZES = (1000, 5000)
BATCH_MARKERS = ("npm://lodash:4.17.15", "gav://org.apache.logging.log4j:log4j-core:2.14.1")

# Public CVEs whose affected packages show how Xray itself names OS packages.
DISCOVERY_CVES = [
    "CVE-2014-0160",  # Heartbleed: openssl, in every Linux distribution
    "CVE-2023-0286",  # openssl, recent distributions
    "CVE-2021-44228",  # Log4Shell
]

DISCOVERY_PREFIXES = ("deb://", "rpm://", "alpine://", "pypi://", "pip://", "rubygems://", "gem://")

SCAN_TIMEOUT_S = 300
POLL_S = 2


class Xray:
    def __init__(self, url, user, token, ca_file, insecure):
        self.base = url.rstrip("/") + "/"
        if user:
            raw = f"{user}:{token}".encode("utf-8")
            self.auth = "Basic " + base64.b64encode(raw).decode("ascii")
        else:
            self.auth = "Bearer " + token
        if insecure:
            self.ctx = ssl._create_unverified_context()  # noqa: S323 - only when asked for
        else:
            self.ctx = ssl.create_default_context(cafile=ca_file) if ca_file else ssl.create_default_context()

    def call(self, method, path, body=None):
        """Returns (status, parsed JSON or text). Never raises for HTTP errors."""
        data = json.dumps(body).encode("utf-8") if body is not None else None
        req = urllib.request.Request(self.base + path, data=data, method=method)
        req.add_header("Authorization", self.auth)
        req.add_header("Accept", "application/json")
        if data is not None:
            req.add_header("Content-Type", "application/json")
        try:
            with urllib.request.urlopen(req, context=self.ctx, timeout=60) as res:
                status, text = res.status, res.read().decode("utf-8", "replace")
        except urllib.error.HTTPError as e:
            status, text = e.code, e.read().decode("utf-8", "replace")
        except urllib.error.URLError as e:
            return 0, f"connection failed: {e.reason}"
        try:
            return status, json.loads(text) if text.strip() else {}
        except ValueError:
            return status, text[:200]


def short(answer):
    """An error answer, cut short. Xray's error texts carry no secrets, but stay brief."""
    if isinstance(answer, dict):
        answer = answer.get("error") or answer.get("errors") or answer.get("info") or answer
    return json.dumps(answer)[:160] if not isinstance(answer, str) else answer[:160]


def check_connection(x, out):
    status, body = x.call("GET", "xray/api/v1/system/version")
    if status == 200 and isinstance(body, dict) and (body.get("xray_version") or body.get("version")):
        version = body.get("xray_version") or body.get("version")
        print(f"Connected. Xray version {version}.")
        out["xray_version"] = version
        return True
    if status in (401, 403):
        print("Xray refused the user name or token (HTTP %d)." % status)
    elif status == 0:
        print("Could not reach the server: %s" % body)
        print("If it uses a company certificate, pass --ca-file with the root CA (PEM).")
    else:
        print("The server did not answer as Xray (HTTP %d): %s" % (status, short(body)))
    out["connection_error"] = status
    return False


def graph_scan(x, ids):
    """One dependency graph scan, the same request the platform makes. Returns {id: count}."""
    body = {"component_id": "xray-probe://candidates", "nodes": [{"component_id": c} for c in ids]}
    status, started = x.call("POST", "xray/api/v1/scan/graph?scan_type=dependency", body)
    if status not in (200, 201, 202) or not isinstance(started, dict) or not started.get("scan_id"):
        return None, "graph scan refused (HTTP %d): %s" % (status, short(started))
    scan_id = started["scan_id"]
    deadline = time.time() + SCAN_TIMEOUT_S
    while True:
        status, result = x.call("GET", f"xray/api/v1/scan/graph/{scan_id}?include_vulnerabilities=true")
        if status not in (200, 202):
            return None, "graph scan result failed (HTTP %d): %s" % (status, short(result))
        state = (result.get("status") or "").lower() if isinstance(result, dict) else ""
        if state in ("", "completed", "done"):
            counts = {c: 0 for c in ids}
            for vuln in result.get("vulnerabilities") or []:
                for comp in (vuln.get("components") or {}):
                    if comp in counts:
                        counts[comp] += 1
            return counts, None
        if state not in ("pending", "scanning", "in_progress"):
            return None, f"graph scan ended as {state!r}"
        if time.time() > deadline:
            return None, "graph scan did not finish in 5 minutes"
        time.sleep(POLL_S)


def fresh_php(x, out):
    """Which CVEs Xray reports for PHP versions just below the December 2026 fixes."""
    print("\n== Does Xray know the PHP flaws fixed on 17 December 2026? ==")
    body = {"component_id": "xray-probe://fresh-php", "nodes": [{"component_id": c} for c in FRESH_PHP]}
    status, started = x.call("POST", "xray/api/v1/scan/graph?scan_type=dependency", body)
    if status not in (200, 201, 202) or not isinstance(started, dict) or not started.get("scan_id"):
        print("  graph scan refused (HTTP %d): %s" % (status, short(started)))
        out["fresh_php"] = {"error": status}
        return
    deadline = time.time() + SCAN_TIMEOUT_S
    while True:
        status, result = x.call("GET", f"xray/api/v1/scan/graph/{started['scan_id']}?include_vulnerabilities=true")
        state = (result.get("status") or "").lower() if isinstance(result, dict) else ""
        if status in (200, 202) and state in ("", "completed", "done"):
            break
        if status not in (200, 202) or state not in ("pending", "scanning", "in_progress") or time.time() > deadline:
            print("  graph scan failed (HTTP %d, %r)" % (status, state))
            out["fresh_php"] = {"error": status}
            return
        time.sleep(POLL_S)
    found = {c: set() for c in FRESH_PHP}
    for vuln in result.get("vulnerabilities") or []:
        ids = {(cve.get("cve") or "") for cve in vuln.get("cves") or []} - {""}
        ids.add(vuln.get("issue_id") or "")
        for comp in (vuln.get("components") or {}):
            if comp in found:
                found[comp] |= ids - {""}
    rows = {}
    for comp, ids in found.items():
        december = [c for c in FRESH_PHP_CVES if c in ids]
        print(f"  {comp:<24} {len([i for i in ids if i.startswith('CVE-')]):>3} CVEs; "
              f"December criticals known: {len(december)}/5 {december}")
        rows[comp] = {"cves": len(ids), "december_criticals": december}
    out["fresh_php"] = rows


def cves_by_component(x, ids):
    """JFrog's 'Find CVEs by Component'. Returns {id: number of CVEs or error text}."""
    status, body = x.call("POST", "xray/api/v1/component/searchCvesByComponents", {"components_id": ids})
    if status != 200:
        return None, "Find CVEs by Component refused (HTTP %d): %s" % (status, short(body))
    found = {}
    rows = body if isinstance(body, list) else body.get("data") or body.get("components") or []
    for row in rows if isinstance(rows, list) else []:
        cid = row.get("component_id") or row.get("component") or row.get("id")
        if not cid:
            continue
        if row.get("error"):
            found[cid] = "error: " + str(row["error"])[:80]
        else:
            found[cid] = len(row.get("cves") or [])
    return found, None


def batch_test(x, out):
    """How many packages one graph scan accepts, and how long it takes."""
    print("\n== Request size: how many packages one scan accepts ==")
    rows = []
    for size in BATCH_SIZES:
        filler = [f"npm://xray-probe-not-a-package-{i}:1.0.0" for i in range(size - len(BATCH_MARKERS))]
        ids = list(BATCH_MARKERS) + filler
        started = time.time()
        counts, error = graph_scan(x, ids)
        seconds = round(time.time() - started)
        found = sum(1 for m in BATCH_MARKERS if counts and counts.get(m, 0) > 0)
        ok = error is None and found == len(BATCH_MARKERS)
        print(f"  {'OK   ' if ok else 'FAIL '} {size} packages in {seconds}s, "
              f"{found}/{len(BATCH_MARKERS)} known-vulnerable found" + (f" - {error}" if error else ""))
        rows.append({"packages": size, "seconds": seconds, "markers_found": found, "ok": ok, "error": error})
        if not ok:
            break
    out["batch"] = rows


def discover(x, out):
    """'Find Component by CVE': Xray's own names for packages hit by public CVEs."""
    print("\n== How Xray itself names packages (from public CVEs) ==")
    status, body = x.call("POST", "xray/api/v1/component/searchByCves", {"cves": DISCOVERY_CVES})
    if status != 200:
        print("  Not available (HTTP %d). It needs the 'Reports Manager' permission; the" % status)
        print("  format tests below do not depend on it.")
        out["discovery"] = {"error": status}
        return
    examples = {}
    rows = body if isinstance(body, list) else body.get("data") or []
    for row in rows if isinstance(rows, list) else []:
        for comp in row.get("components") or []:
            cid = comp.get("name") or comp.get("component_id") or comp.get("id") or ""
            if not isinstance(cid, str):
                continue
            for prefix in DISCOVERY_PREFIXES:
                if cid.startswith(prefix):
                    examples.setdefault(prefix, [])
                    if len(examples[prefix]) < 8 and cid not in examples[prefix]:
                        examples[prefix].append(cid)
    if not examples:
        print("  Xray answered, but with no deb/rpm/alpine/python/ruby names. Raw shape:")
        print("  " + short(body))
    for prefix, ids in sorted(examples.items()):
        print(f"  {prefix}")
        for cid in ids:
            print(f"     {cid}")
    out["discovery"] = examples


def main():
    p = argparse.ArgumentParser(description="Find which package name formats a JFrog Xray understands.")
    p.add_argument("--url", required=True, help="JFrog platform address, e.g. https://artifactory.example.com")
    p.add_argument("--user", help="User name for Basic authentication (what the platform uses). Omit for a Bearer access token.")
    p.add_argument("--ca-file", help="Company root CA certificate (PEM) if the server's certificate is not public.")
    p.add_argument("--insecure", action="store_true", help="Do not check the server's certificate. Avoid; prefer --ca-file.")
    p.add_argument("--report", help="Also write the results to this JSON file (no address, no token).")
    p.add_argument("--only", help="Test only these package types, comma-separated (e.g. debian,ubuntu,rpm).")
    p.add_argument("--round", type=int, choices=(1, 2, 3), default=2,
                   help="1 = the basic formats (already run), 2 = releases, names, runtimes, request size (default), "
                        "3 = PHP and other programs compiled into images, and the December 2026 PHP flaws.")
    p.add_argument("--skip-batch", action="store_true", help="Skip the request-size test (round 2).")
    args = p.parse_args()

    token = os.environ.get("XRAY_TOKEN") or getpass.getpass("Xray token (not shown): ")
    if not token:
        sys.exit("No token given.")

    x = Xray(args.url, args.user, token.strip(), args.ca_file, args.insecure)
    out = {"tested_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "round": args.round}

    if not check_connection(x, out):
        sys.exit(1)

    if args.round == 1:
        discover(x, out)

    pool = {1: CANDIDATES, 2: ROUND2, 3: ROUND3}[args.round]
    types = pool
    if args.only:
        wanted = [w.strip().lower() for w in args.only.split(",")]
        types = {k: v for k, v in pool.items() if any(k.lower().startswith(w) for w in wanted)}
    ids = [cid for entries in types.values() for cid, _ in entries]

    print(f"\n== Trying {len(ids)} candidate names with the graph scan (what the platform uses) ==")
    graph, graph_error = graph_scan(x, ids)
    if graph_error:
        print("  " + graph_error)

    by_comp, comp_error = None, None
    if args.round == 1:
        print("== The same names with 'Find CVEs by Component' (what the JFrog team suggested) ==")
        by_comp, comp_error = cves_by_component(x, ids)
        if comp_error:
            print("  " + comp_error)

    print("\nG = findings from the graph scan, C = CVEs from Find CVEs by Component.")
    print("A number above 0 means Xray recognised that name. 0 or 'unknown' means not recognised")
    print("(or, rarely, no known vulnerability). '-' means that check was not available.\n")
    results = {}
    for ptype, entries in types.items():
        print(f"{ptype}")
        results[ptype] = []
        for cid, why in entries:
            g = "-" if graph is None else graph.get(cid, 0)
            c = "-" if by_comp is None else by_comp.get(cid, 0)
            c_shown = "unknown" if isinstance(c, str) and c.startswith("error") else c
            works = (isinstance(g, int) and g > 0) or (isinstance(c, int) and c > 0)
            mark = "WORKS" if works else "     "
            print(f"  {mark}  G={g!s:<4} C={c_shown!s:<8} {cid}   ({why})")
            results[ptype].append({"id": cid, "why": why, "graph_findings": g, "cves": c, "works": works})
        print()
    out["results"] = results
    if graph_error:
        out["graph_error"] = graph_error
    if comp_error:
        out["find_cves_error"] = comp_error

    print("Summary - formats that worked:")
    for ptype, rows in results.items():
        ok = [r["id"] for r in rows if r["works"]]
        print(f"  {ptype:<24} {ok[0] if ok else 'none recognised'}" + (f"  (+{len(ok) - 1} more)" if len(ok) > 1 else ""))

    if args.round == 2 and not args.skip_batch and not args.only:
        batch_test(x, out)

    if args.round == 3:
        fresh_php(x, out)

    if args.report:
        with open(args.report, "w", encoding="utf-8") as fh:
            json.dump(out, fh, indent=2)
        print(f"\nWritten to {args.report}. It holds no address and no token.")


if __name__ == "__main__":
    main()
