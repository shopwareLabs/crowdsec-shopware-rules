# CrowdSec AppSec Rules for Shopware

[![Rules](https://github.com/shopwareLabs/crowdsec-shopware-rules/actions/workflows/test.yaml/badge.svg)](https://github.com/shopwareLabs/crowdsec-shopware-rules/actions/workflows/test.yaml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
![Status: experimental](https://img.shields.io/badge/status-experimental-orange.svg)

Virtual-patching and containment rules for [Shopware 6](https://www.shopware.com/),
written in the native
[CrowdSec AppSec rule format](https://docs.crowdsec.net/docs/next/appsec/create_rules/)
and verified against the real CrowdSec rule converter and Coraza engine.

> [!WARNING]
> **This project is experimental.** Rules, rule names, profiles and their coverage
> may change or be removed without notice, and there are no stability or
> compatibility guarantees between commits. The rules have documented gaps and can
> block legitimate requests. Evaluate them in a staging environment before any
> production use, and use them at your own risk.

> [!IMPORTANT]
> These rules are defense in depth, not a replacement for application fixes. Keep
> Shopware and the Shopware Security plugin up to date.

This is an independent community project. It is not an official Shopware or
CrowdSec distribution.

## Contents

- [Overview](#overview)
- [Profiles and trade-offs](#profiles-and-trade-offs)
- [Installation](#installation)
- [Testing and maintenance](#testing-and-maintenance)
- [Deployment boundaries](#deployment-boundaries)
- [Repository layout](#repository-layout)
- [Contributing](#contributing)
- [License](#license)

## Overview

- **16 targeted rules** for aggregation identifiers and field paths, nested avatar
  writes, User/Integration cloning, GET/HEAD subscription mutations, and the
  6.7.17.1 / 6.6.10.34 fixes (app asset scripts, unauthenticated MCP bundle route,
  Store API base URL, admin order checkout permissions, app-delegated identity
  writes, access key ownership, admin password recovery records, flow trigger
  object injection, and Twig controller/method escapes).
- **16 opt-in containment rules** that restrict features such as direct newsletter
  confirmation, admin-identity writes, media storage/import/upload, and app delegation.
- **292 request regression cases**, including benign requests, JSON escapes,
  query/form/multipart input, Unicode, route scoping, and explicit known gaps.

The repository has no Shopware or PHP dependency. Rules do not detect the installed
Shopware version and are not substitutes for upstream application fixes.

## Profiles and trade-offs

| Profile | Purpose | Default selection |
| --- | --- | --- |
| `shopware/targeted` | Narrow request-level mitigations, still with documented gaps | Suggested starting point after staging |
| `shopware/containment` | Disable or restrict vulnerable features, including legitimate usage | **Opt-in only; select rules individually** |

Review the rule YAML and its request cases before enabling it. In particular:

- Clone protection covers only User/Integration clones, not other entities' protected fields.
- Subscription method checks do not establish customer ownership.
- The avatar rule is not a complete JSON schema validator.
- Empty JSON objects/arrays may have no parsed leaf fields and evade field-name rules.
- `application/vnd.api+json` bodies are not parsed into fields by `crowdsecurity/base-config`, so body rules
  do not see them. Only the 6.7.17.1 rules that say so block JSON:API requests on their routes.
- Media URL rules disable specific import endpoints; they do not solve outbound DNS rebinding.
- SVG containment only covers the declared query extension, not every possible SVG ingestion path.
- Presigned-upload, admin-identity, and delegated-user containment rules disable legitimate API functionality.
- Active-media containment does not inspect stored media or reliably infer multipart content types.
- Containment rules cannot distinguish privileged administrators from attackers.

### Shopware 6.7.17.1 and 6.6.10.34 fixes

Both releases ship the same fixes, except for the MCP route, which only affects 6.7.14.0 and newer.

| Fix | Rule | Covers | Does not cover |
| --- | --- | --- | --- |
| App assets may publish executable files / server config | `vpatch-app-asset-scripts` | Requests to `/bundles/**` and `/theme/**` for PHP extensions in any part of a path segment (`x.php.jpg`, `x.php/y.css`), other script extensions as the last extension of a segment, `.htaccess`, `.htpasswd`, `.user.ini`, `web.config` | Publication itself; HTML pages published by apps (stored XSS) — run the cleanup from the release notes; non-PHP script extensions as inner extension (`x.pl.txt`), which would also block locale assets such as `datepicker.pl.min.js`; installations below a sub-directory |
| MCP bundle recipe exposes `/mcp` without auth | `vpatch-mcp-bundle-route` | Default `/mcp` route of `symfony/mcp-bundle` | Servers configured on other paths |
| `core.store.apiUri` writable via system config | `vpatch-store-api-uri` | `/_action/system-config(/batch)`, `/api/system-config` and sync writes naming the key; all JSON:API writes to `/api/system-config` | Updates of the existing record by id that only send `configurationValue` (entity or sync), which the Administration also uses for other keys; other ways to alter stored config (DB, CLI) |
| Arbitrary checkout permissions on admin customer switch | `vpatch-proxy-checkout-permissions` | Known `CheckoutPermissions` other than `allowProductPriceOverwrites` | Permissions added by plugins; missing ACL on `/_proxy/store-api` and `/_proxy-order` (needs update) |
| Apps change users/access keys via `sw-app-user-id` | `vpatch-app-user-identity-writes` | Direct user/access-key writes and sync of `user`/`user_access_key` with that header (also spelled with underscores) | Nested writes through other entities |
| GHSA-78cc-f47c-q89h reassigning an existing access key to another user (6.6; the field is immutable in 6.7) | `vpatch-user-access-key-owner` | `PATCH` of a user access key that names its owner; all JSON:API `PATCH` requests to a user access key | Sync upserts and nested writes through `user`, which look like legitimate key creation |
| GHSA-r73g-j67f-wc4x admin password recovery records writable via API | `vpatch-ghsa-r73g-j67f-wc4x` | Direct, clone and sync writes to `user_recovery`, and nested writes through `user.recoveryUser` (present before 6.7.16.1 / 6.6.10.32), including all JSON:API writes to `/api/user`; the regular `/api/_action/user/user-recovery` flow stays available | Records that were already created |
| GHSA-qqj6-2rqf-c3fh PHP object injection via custom flow triggers | `vpatch-ghsa-qqj6-2rqf-c3fh` | Serialized PHP objects in the `message` field of `/api/_action/trigger-event/*` | Events dispatched by PHP code |
| GHSA-6799-2cr5-95f5 Twig `controller()` rendering | `vpatch-ghsa-6799-2cr5-95f5` | Admin API writes whose value has a Twig tag followed by `controller('…')`, `fragment_uri(` or `/_fragment`, or `controller(` with any argument inside one Twig tag; JSON:API writes to mail template, mail header/footer, SEO URL template and product export entities | Templates from apps/plugins/themes on disk, dynamic names, `controller(variable)` after a hash nested more than two levels deep in the same tag, JSON:API writes to other entities |
| Twig sandbox escapes (`__construct`, magic methods, `Closure::*`, `uasort`/`uksort`, `unserialize`, `replaceMatches`, …) | `vpatch-twig-unsafe-methods` | The same Admin API template writes: distinctive method calls anywhere after a Twig tag; `.bind(`/`.call(`, magic names without parentheses and quoted method names only inside one Twig tag | Concatenated method names, app scripts in archives, `.bind(`/`.call(` after a hash nested more than two levels deep in the same tag, JSON:API writes to other entities; may block JS such as `.call(` written inside `{{ … }}` (e.g. Vue templates) |

No request rule is provided for hashed admin recovery tokens, recovery-token rate
limiting, the First Run Wizard verification file contents, MCP context resolution
or GHSA-8ww6-g4h3-jmqr (path traversal through the app name, which is inside the
uploaded archive): these need the application update.

## Installation

### Requirements

- **CrowdSec 1.7.6 or newer.**
- An **AppSec-capable remediation component** configured to send requests **and
  bodies** to AppSec. Merely copying YAML or installing a log-only bouncer will not
  protect HTTP requests.

The local engine tests pin CrowdSec 1.7.8 and CrowdSec's Coraza 3.3.3 fork (see
[`go.mod`](go.mod)); re-test when upgrading.

The examples below assume Linux, an existing CrowdSec installation and a same-host
AppSec connector. They do not configure your reverse proxy for you.

### 1. Install the standard AppSec configuration

```sh
sudo cscli collections install crowdsecurity/appsec-virtual-patching
```

This provides `crowdsecurity/appsec-default` and the `crowdsecurity/base-config`
body processors. These custom rules rely on parsed JSON/form fields; **do not load
them without the base body processors**.

### 2. Copy rules and the targeted profile

From this repository:

```sh
sudo install -d -m 750 /etc/crowdsec/appsec-rules/shopware
sudo install -d -m 750 /etc/crowdsec/appsec-configs/shopware
sudo install -m 640 appsec-rules/shopware/*.yaml /etc/crowdsec/appsec-rules/shopware/
sudo install -m 640 appsec-configs/shopware/targeted.yaml /etc/crowdsec/appsec-configs/shopware/
```

Only rules selected by an active AppSec configuration run. Installing the files
alone does not enable the containment profile. Avoid broad `shopware/*` selectors.
Ensure the CrowdSec service user can read the installed files/directories.

### 3. Merge into your AppSec acquisition

Use [`examples/acquis.yaml`](examples/acquis.yaml) as a reference. If an AppSec
listener already exists, add `shopware/targeted` to its `appsec_configs`; **do not
create a second listener on the same port**.

```yaml
source: appsec
listen_addr: 127.0.0.1:7422
appsec_configs:
  - crowdsecurity/appsec-default
  - shopware/targeted
labels:
  type: appsec
```

Configure your remediation component to use that listener. For containers/remote
connectors, change the bind address and secure connectivity appropriately; never
expose the AppSec listener publicly.

### 4. Validate, reload and exercise a staging shop

```sh
sudo crowdsec -t
sudo systemctl reload crowdsec
sudo cscli appsec-rules list
sudo cscli appsec-configs list
```

Check CrowdSec startup logs for the selected `shopware/` rules. Then test **through
the reverse proxy**, not directly against the Shopware origin or port 7422:

```sh
curl -i -X POST 'https://YOUR-STAGING-SHOP/store-api/product' \
  -H 'Content-Type: application/json' \
  --data '{"aggregations":[{"name":"bad`alias","type":"count","field":"id"}]}'
```

With the targeted profile enforced, expect an AppSec block (normally HTTP 403).
Verify the matching `shopware/vpatch-ghsa-2qxr-vvj4-5934` rule in CrowdSec logs/alerts.
A bare 403 is not proof: Shopware or another WAF rule could also reject the request.

Test checkout, account management, Administration and integrations before rollout.
Ban remediation/your existing profiles can also result in IP decisions; use a
controlled staging client, not your only production administration connection.

### Opt-in containment

Copy selected names from `appsec-configs/shopware/containment.yaml` into a new local
AppSec configuration and add it to your acquisition. **Do not enable all 16 rules
blindly.** The supplied containment profile is a menu/bundle, not a recommendation
for normal shops. Test each selected rule against your real administration and
integration workflows before rollout.

To roll back, remove the custom config reference/rule names from acquisition and
reload CrowdSec; keep the standard rules. Remove only this repository's files if
you later uninstall them.

## Testing and maintenance

```sh
# Go >= 1.26.1; downloads pinned testing dependencies, no Docker or Shopware needed
go test ./...
go vet ./...

# Generated CrowdSec/Nuclei fixtures
python3 -m venv .venv
.venv/bin/pip install -r requirements-dev.txt
.venv/bin/python scripts/generate.py --check
```

The Go tests use **CrowdSec's actual rule converter and Coraza engine**, not a
regex simulation. They verify every rule has block/pass cases, profile
membership and combined profile compilation. They are not a live
Shopware exploit test or a test of your proxy's body forwarding.

The [testing guide](docs/testing.md) explains the generated `.appsec-tests/` fixtures
and the official `cscli hubtest --appsec` workflow. Use only its disposable nginx
server: these fixtures deliberately assert pass/block responses and are not a
scanner for public sites.

### Changing rules

1. Edit `appsec-rules/shopware/*.yaml` and add positive **and** negative cases in
   `tests/cases/*.json`. Keep known-gap cases rather than hiding them.
2. Update profile membership and the README trade-offs when scope changes.
3. Run `python scripts/generate.py`, `go test ./...`, and the hubtests.
4. Never label a backend-only fix as covered by a payload signature.

## Deployment boundaries

- Paths assume installation at the domain root. Adapt and test language/base-path
  prefixes, rewrites, commercial routes and custom endpoints in your deployment.
- Request parsing must agree with Shopware: content types, duplicate JSON keys,
  duplicate parameters, invalid JSON, encodings, decompression and body limits can
  create gaps. Reject ambiguous/malformed requests at the proxy; enforce body
  limits and decide explicitly how AppSec outages/oversized bodies are handled.
- JSON fields are decoded by the base processor (`json.` keys). These rules do not
  pretend that raw-body substring matching is equivalent to JSON parsing.
- Direct API rules do not automatically cover `_action/sync`, nested DAL writes,
  stored data, scheduled tasks, CLI actions, uploads inside archives or outbound
  connections.
- Block direct access to the origin and trust forwarded headers only from your
  actual proxy. Configure Shopware `APP_URL` and trusted hosts independently.

## Repository layout

```text
appsec-rules/shopware/     CrowdSec native YAML rules
appsec-configs/shopware/   Explicit targeted / opt-in containment selections
.appsec-tests/            Generated hubtest configs and Nuclei templates
examples/                 Acquisition example
scripts/generate.py       Rebuild hubtest fixtures
tests/                    Real-engine tests and HTTP request cases
```

## Contributing

Issues and pull requests are welcome. Please follow the steps in
[Changing rules](#changing-rules) and include both blocking and passing request
cases for every rule change.

Do not report unpatched Shopware vulnerabilities in public issues; follow the
[Shopware security policy](https://github.com/shopware/shopware/security/policy)
instead.

## License

Released under the [MIT License](LICENSE).
