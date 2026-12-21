#!/bin/bash
# Builds demo git repositories with fake secrets for the fake GitLab (server.mjs). Every value is
# made up. Token prefixes are written as placeholders (@GLPAT@, @AKIA@, ...) and filled in only in
# the generated repositories, so no token-shaped text is committed here: GitHub's push protection
# refuses it, rightly. Run with Git Bash: bash scripts/fake-gitlab/make-repos.sh
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
rm -rf "$here/repos" "$here/work"
mkdir -p "$here/repos" "$here/work"

# Turns the placeholders into the real-looking prefixes in the working files, then stages them.
fill() {
  find . -path ./.git -prune -o -type f -print0 | xargs -0 -r sed -i \
    -e 's/@GLPAT@/glp''at/g' -e 's/@AKIA@/AK''IA/g' -e 's/@PRIVATE@/PRIV''ATE/g' -e 's/@SLACK@/sl''ack/g' \
    -e 's/@SG@/S''G/g' -e 's/@NPM@/n''pm/g' -e 's/@GHP@/gh''p/g' -e 's/@SKLIVE@/sk_l''ive/g' -e 's/@TWILIO@/S''K/g'
  git add -A
}

commit() { # author email date message
  fill
  GIT_AUTHOR_NAME="$1" GIT_AUTHOR_EMAIL="$2" GIT_AUTHOR_DATE="$3" \
  GIT_COMMITTER_NAME="${COMMITTER:-$1}" GIT_COMMITTER_EMAIL="${COMMITTER_EMAIL:-$2}" GIT_COMMITTER_DATE="$3" \
  git commit -q -m "$4"
}

repo() { # group/name
  local dir="$here/work/$1"
  mkdir -p "$dir"; cd "$dir"; git init -q -b main
  printf '# %s\n' "$1" > README.md; git add .; commit "Levan Tsiklauri" "levan.t@corp.example" "2025-03-01T09:00:00Z" "initial commit"
}

publish() { # group/name
  mkdir -p "$(dirname "$here/repos/$1.git")"
  git clone -q --bare "$here/work/$1" "$here/repos/$1.git"
  git -C "$here/repos/$1.git" config http.receivepack false
}

# checkout-web: an AWS key in history only, a generic key still there.
repo storefront/checkout-web
mkdir -p deploy src/config
printf 'import boto3\nACCESS_KEY = "@AKIA@Q3EGRPLM7HXN4WZD"\nSECRET = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYzQ8kR2vN5m"\n' > deploy/upload.py
git add .; commit "Marco Rossi" "marco.rossi@corp.example" "2025-03-02T10:15:00Z" "temp upload fix"
git rm -q deploy/upload.py; commit "Marco Rossi" "marco.rossi@corp.example" "2025-03-03T08:00:00Z" "remove upload script"
printf 'export const analytics = {\n  endpoint: "https://collect.example",\n  apiKey: "Zk8qT2mW9xLp4RvB7nJc3HdF6sYa1GeU",\n};\n' > src/config/analytics.ts
git add .; commit "Marco Rossi" "marco.rossi@corp.example" "2026-12-01T11:20:00Z" "analytics config"
# A later commit by someone else: the analytics key goes, a Twilio key comes in an example file.
printf 'export const analytics = {\n  endpoint: "https://collect.example",\n};\n' > src/config/analytics.ts
printf 'TWILIO_API_KEY=@TWILIO@3f8c1a9e7b2d4f6a8c0e1b3d5f7a903d\n' > .env.example
git add .; commit "Priya Shah" "priya.shah@corp.example" "2026-12-18T10:00:00Z" "move analytics key out; twilio example"
# A dev branch with a key of its own (for branches per environment), and a release branch listed nowhere.
git checkout -q -b dev
mkdir -p src/payments
printf 'export const stripeKey = "@SKLIVE@_4eC39HqLyjWDarjtT1zdp7dc";\n' > src/payments/stripe.ts
git add .; commit "Giorgi Kapanadze" "giorgi.k@corp.example" "2026-12-19T15:30:00Z" "stripe checkout (wip)"
git checkout -q -b release-9 main
printf 'NPM_TOKEN=@NPM@_aB3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1xY3zA5\n' > .npmrc
git add .; commit "Giorgi Kapanadze" "giorgi.k@corp.example" "2026-12-19T16:00:00Z" "publish config"
git checkout -q main
publish storefront/checkout-web

# payments-api: a GitLab token in a script, and a generic key silenced with gitleaks:allow later.
repo identity/payments-api
mkdir -p ci src/clients
printf '#!/bin/sh\nTOKEN="@GLPAT@-Rk3mQ8vZ2xW7nB5tY9pL"\ncurl -H "PRIVATE-TOKEN: $TOKEN" https://gitlab.corp.example/api/v4/projects\n' > ci/publish.sh
git add .; commit "Jane Developer" "jane.developer@corp.example" "2026-01-15T14:00:00Z" "add publish script"
printf 'const FX_API_KEY = "9d3aF7kQ2mX8wR4tZ6bN1cV5hJ0pL3sE";\nexport function rate() { return FX_API_KEY; }\n' > src/clients/fx.ts
git add .; commit "Jane Developer" "jane.developer@corp.example" "2026-11-30T16:45:00Z" "fx client"
printf 'const FX_API_KEY = "9d3aF7kQ2mX8wR4tZ6bN1cV5hJ0pL3sE"; // gitleaks:allow\nexport function rate() { return FX_API_KEY; }\n' > src/clients/fx.ts
git add .; COMMITTER="Build Bot" COMMITTER_EMAIL="bot@corp.example" commit "Jane Developer" "jane.developer@corp.example" "2026-12-09T09:10:00Z" "fix build"
publish identity/payments-api

# identity-provider: a private key and an expired sample JWT in tests.
repo payments/identity-provider
mkdir -p certs tests
cat > certs/dev-signing.key <<'KEY'
-----BEGIN RSA @PRIVATE@ KEY-----
MIIEpAIBAAKCAQEAuB8QfS3tK9mZ2vW1xR7pL4nE6qH0cJ5dY8gT3bU2oA9sF1kM
kR7wN2xV5pQ8mL3tZ6bH9cJ1dF4gS7vY0eW2rT5uI8oP3aK6sD9fG2hJ5kL8zX1c
V4bN7mQ0wE3rT6yU9iO2pA5sD8fG1hJ4kL7zX0cV3bN6mQ9wE2rT5yU8iO1pA4sD
-----END RSA @PRIVATE@ KEY-----
KEY
git add .; commit "Bob Jones" "bob.jones@corp.example" "2026-11-12T13:00:00Z" "silence scanner"
printf 'const token = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c";\n' > tests/auth.spec.ts
git add .; commit "Bob Jones" "bob.jones@corp.example" "2026-07-07T10:00:00Z" "auth tests"
publish payments/identity-provider

# ledger-db: the same GitLab token as payments-api (one secret, two places).
repo payments/ledger-db
mkdir -p scripts
printf '#!/bin/sh\n# nightly backup\nGITLAB_TOKEN=@GLPAT@-Rk3mQ8vZ2xW7nB5tY9pL\npg_dump ledger > /backup/ledger.sql\n' > scripts/backup.sh
git add .; commit "Levan Tsiklauri" "levan.t@corp.example" "2026-04-11T22:00:00Z" "nightly backup"
publish payments/ledger-db

# catalogue-service: a Slack webhook and a SendGrid key.
repo platform/catalogue-service
mkdir -p alerts src/mail
printf 'const hook = "https://hooks.@SLACK@.com/services/T04K7QX2M/B05L8RY3N/q8Wz2Lm5Rt9Xk3Vb7Nc4Hd6J";\n' > alerts/notify.js
printf 'SENDGRID_KEY = "@SG@.k3Lm9QxR2vT8wZ5nB7cY4h.Jd6Fs1Ga0Pe9Lu2Ki5Mo8Nw3Qr7Tv4Xy1Zb6Cd9Ef2"\n' > src/mail/sender.py
git add .; commit "Anna Lee" "anna.lee@corp.example" "2026-08-19T08:30:00Z" "alerts to slack"
publish platform/catalogue-service

# orders-db: everything that must not hide a secret, and the usual false positives.
# - src/db/conn.ts: a GitHub token listed in the repository's own .gitleaksignore (reported anyway,
#   "In .gitleaksignore"), next to a .gitleaks.toml that tries to replace every rule (never used).
# - test/fixtures/payment.json: a Stripe key in a test folder (hidden only with "skip test folders").
# - node_modules/: an AWS key gitleaks' own rules skip.  config/sample.env: a "dummy" placeholder.
repo identity/orders-db
printf 'CREATE TABLE orders (id bigint primary key);\n' > schema.sql; git add .; commit "Giorgi Kapanadze" "g.kapanadze@corp.example" "2026-10-28T12:00:00Z" "schema"
mkdir -p src/db test/fixtures node_modules/legacy-sdk config
printf 'import { Pool } from "pg";\nexport const githubToken = "@GHP@_8fK2mQ9xLp4RvB7nJc3HdF6sYa1GeUz0Wt5N";\n' > src/db/conn.ts
printf '{ "stripe": "@SKLIVE@_51HqT2mW9xLp4RvB7nJc3HdF6sYa1GeU8kR2vN5mQ" }\n' > test/fixtures/payment.json
printf 'module.exports = { key: "@AKIA@Z7MQ3EGRPLHXN4WD" };\n' > node_modules/legacy-sdk/index.js
printf 'API_KEY="dummy7f3a9c2e5b8d1f4a6c0e9b2d"\n' > config/sample.env
git add -f .; commit "Bob Jones" "bob.b@corp.example" "2026-12-10T09:30:00Z" "db connection and test fixtures"
printf 'src/db/conn.ts:github-pat:2\n' > .gitleaksignore
printf 'title = "ours"\n[[rules]]\nid = "nothing"\nregex = "zzzzqqqq"\n' > .gitleaks.toml
git add .; commit "Giorgi Kapanadze" "giorgi.k@corp.example" "2026-12-12T16:45:00Z" "silence scanner"
publish identity/orders-db

# legacy-reporting (archived): an npm token.
repo storefront/legacy-reporting
printf '//registry.npmjs.org/:_authToken=@NPM@_aB3dE5fG7hJ9kL1mN2pQ4rS6tU8vW0xY2zA4\n' > .npmrc; git add .; commit "Sandro Gelashvili" "s.gelashvili@corp.example" "2026-12-14T15:00:00Z" "ci needs it"
publish storefront/legacy-reporting

cd "$here"
rm -rf "$here/work"
find "$here/repos" -maxdepth 2 -name '*.git' | sed "s|$here/repos/||"
