# Testing

## Local engine regression suite

```sh
go test -count=1 -v ./...
go vet ./...
```

The tests load strict YAML, call CrowdSec v1.7.6's `CustomRule.Convert`, compile the
result with Coraza v3.3.3, and process each HTTP request through phases 1 and 2.
JSON, URL-encoded and multipart processors are enabled as in the standard AppSec
base rule. No production CrowdSec installation is touched.

Cases named `*-known-gap` intentionally expect **no block**. They document where
request mitigations fall short of the plugin; passing these tests is not a claim
of complete advisory protection. For example, Coraza emits scalar JSON leaves,
not a leaf for an empty object, so an empty review association is not detected.

Unicode controls use `\p{Cc}`, matching the plugin's intent. Do not replace this
with a byte range such as `[\x7f-\x9f]`: Coraza can choose a binary matcher for that
expression and incorrectly reject UTF-8 continuation bytes in legitimate names.

The tests do not exercise a live connector, HTTP/2, proxy rewrites, body truncation,
Shopware routing or exploitable backend state. Test those in staging separately.

## CrowdSec hubtests (end to end)

The generated `.appsec-tests/` tree follows the
[official creation/testing guide](https://docs.crowdsec.net/docs/next/appsec/create_rules/).
Use an installed `crowdsec`/`cscli` (1.7.6+), Docker Compose and Nuclei v3 with flow
support. Prefer a disposable Linux environment. The nginx test backend must return
200 for allowed requests and the AppSec bouncer must return 403 for blocked ones.

The standalone repo intentionally does not vendor the CrowdSec Hub's Docker and
runtime templates. Overlay just this repository's namespaced rules/tests onto a
**fresh disposable Hub checkout**:

```sh
# Run from this repository; adjust the destination if needed.
REPO="$PWD"
HUB="$(mktemp -d)/hub"
git clone --depth 1 https://github.com/crowdsecurity/hub.git "$HUB"
mkdir -p "$HUB/appsec-rules/shopware"
cp "$REPO"/appsec-rules/shopware/*.yaml "$HUB/appsec-rules/shopware/"
cp -R "$REPO"/.appsec-tests/shopware-* "$HUB/.appsec-tests/"
cd "$HUB"

# Start the official test-only nginx/bouncer target.
docker compose -f docker/appsec/docker-compose.yaml up -d

# One example, then all rules from this repository:
cscli hubtest run shopware-vpatch-ghsa-2qxr-vvj4-5934 --appsec
for test in .appsec-tests/shopware-*; do
  cscli hubtest run "${test##*/}" --appsec || exit 1
done

# Stop the disposable target when finished, including after failed tests.
docker compose -f docker/appsec/docker-compose.yaml down
```

Each config installs `crowdsecurity/base-config` and **only the rule under test**.
Do not add the whole virtual-patching collection to the test profile: an unrelated
rule could mask a failure. Tests use native field decoding rather than
pre-normalized strings.

Each Nuclei template uses `http(1) && http(2) && ...` and internal matchers on all
but the last request. Consequently all positive and negative cases must succeed
before the template emits a result. This prevents a single successful request
from hiding failures elsewhere in the same template. Redirect following and
cookie reuse are disabled.

To validate just Nuclei syntax with an installed Nuclei v3:

```sh
for config in .appsec-tests/shopware-*; do
  nuclei -validate -duc -t "$config/${config##*/}.yaml" || exit 1
done
```

Never point these regression templates at a production shop or third-party host.
The payloads and expected statuses are designed for the disposable dummy backend,
not to determine whether an arbitrary shop is vulnerable.

On failures inspect `.appsec-tests/<name>/runtime/`, including CrowdSec startup
logs and Nuclei stderr/stdout. Retain the runtime until the failure is understood.
See the official guide for platform-specific binary paths and Hub setup details.

## Generated files

```sh
python3 -m venv .venv
.venv/bin/pip install -r requirements-dev.txt
.venv/bin/python scripts/generate.py
.venv/bin/python scripts/generate.py --check
```

The generator reads committed rules and `tests/cases/*.json`. It needs no sibling
Shopware checkout, network access or credentials. CI verifies generation is current
and runs the real-engine suite; it does not run a live Shopware server.
