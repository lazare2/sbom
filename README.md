# Internal SBOM / Dependency Management Platform

The platform answers four questions about everything the company builds:

- **What is inside our software?** Every package in every build, now and in the past.
- **Which of it is vulnerable or malicious, and what should we upgrade?**
- **Who owns it, and is it getting better?** By squad, by tribe, and over time.
- **Has anyone committed a password, key or token?** Secret scanning of the GitLab repositories
  linked to projects, with gitleaks.

It works like this: a CI pipeline scans the image it just built with
[Syft](https://github.com/anchore/syft) and uploads the result, a CycloneDX JSON file called
an SBOM. The platform stores it permanently, makes it searchable, and keeps checking its
packages against vulnerability databases as those change. Reports and alerts can be sent by email
to the people and teams they concern.

```
CI pipeline ── SBOM ──► API ──► PostgreSQL + stored SBOM files
                         │
                         ├─ background jobs: scanners (Grype, Trivy, OSV, optionally JFrog
                         │  Xray), malicious-package feed, nightly history, automatic
                         │  emails, Active Directory sync, GitLab repository checks,
                         │  secret scanning (git + gitleaks)
                         ▼
                      Web app (SBOM and Secrets areas, search, reports, admin)
```

Vulnerability scanning, malicious-package checks and secret scanning are built in and **off by
default**. Without them the platform is a dependency inventory. Email needs a mail server, set in the app.

## Where to read what

| You want to | Read |
|---|---|
| Understand how it is built, or add something to it | [docs/architecture.md](docs/architecture.md) |
| Run it on your PC, test it, use the demo | [docs/development.md](docs/development.md) |
| Know what every page does | [docs/features.md](docs/features.md) |
| Know who can see and do what | [docs/access.md](docs/access.md) |
| Understand vulnerability, malicious-package and secret checks | [docs/scanning.md](docs/scanning.md) |
| Send SBOMs from CI, or use the API | [docs/api.md](docs/api.md); ready-made steps for GitLab and Jenkins in `ci-templates` |
| Know why something was built the way it is | [docs/design-decisions.md](docs/design-decisions.md) |
| Install, upgrade or back up a server | [deploy/README.md](deploy/README.md) |
| Release a new version | [RELEASING.md](RELEASING.md) |
| See what changed | [CHANGELOG.md](CHANGELOG.md) |

[CLAUDE.md](CLAUDE.md) is the short version of all this for Claude Code, which reads it at the
start of every conversation.

## The words used everywhere

| Word | Meaning |
|---|---|
| **Project** | One piece of software, such as `payments-api`. It exists once, however many places it runs in. Up to 0.7.6 it was called an *application*. |
| **Environment** | A place projects run: Test, Preprod, Production. They have an order, and one can be marked as production. |
| **Project instance** | One project in one environment. Builds, packages and vulnerabilities belong to the instance, because Test and Production can run different builds. |
| **Scan** (or **build**) | One uploaded SBOM. The newest one is the instance's current build; older ones are kept. |
| **Component** | One exact package version, such as `lodash 4.17.21`. Stored once and shared by every build that has it. |
| **Finding** | One vulnerability in one package. |
| **Application dependencies / runtime image** | Packages the team chose, and packages that came with the operating system image. Always counted apart. |
| **Squad, tribe, group** | A team; a set of teams; a named set of projects. All three can give people access. |
| **Automatic email** | A template, one environment and its recipients: a monthly report, a daily summary or an alert. Everybody gets only the projects they can see. |
| **Accepted risk** | A finding someone decided to live with, with a reason. It leaves the counts but stays on record. |

## Quick start

With Docker only, from a clone of this repository:

```bash
cp .env.docker.example .env     # then set SESSION_SECRET and BOOTSTRAP_ADMIN_PASSWORD
docker compose up -d --build
```

Open <http://localhost:8080>. Use `.env.docker.example`, not `.env.example`: the second one is
for running the code directly, and its `PUBLIC_URL` makes the browser's requests fail here.

Data lives in Docker volumes. `docker compose down`, a reboot or a rebuild keep it. **`docker
compose down -v` deletes everything.**

To run the code directly while developing, see [docs/development.md](docs/development.md). For a
real server, including one with no internet, see [deploy/README.md](deploy/README.md).

## Built with

PostgreSQL 16, Fastify 5 and TypeScript, Drizzle ORM, React 19 with Vite and Tailwind 4. One npm
workspace with three packages: `shared` (the API's types and validation), `api` and `web`.
