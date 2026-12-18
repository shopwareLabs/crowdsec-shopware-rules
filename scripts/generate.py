#!/usr/bin/env python3
"""Generate CrowdSec hubtest fixtures from the committed rules and request cases."""
import argparse
import json
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]


class Dumper(yaml.SafeDumper):
    pass


def string(dumper, value):
    return dumper.represent_scalar("tag:yaml.org,2002:str", value, style="|" if "\n" in value else None)


Dumper.add_representer(str, string)


def dump(value):
    return yaml.dump(value, Dumper=Dumper, sort_keys=False, width=100)


def generate():
    outputs = {}
    rule_paths = sorted((ROOT / "appsec-rules/shopware").glob("*.yaml"))
    for rule_path in rule_paths:
        slug = rule_path.stem
        cases = json.loads((ROOT / "tests/cases" / f"{slug}.json").read_text())
        test_name = "shopware-" + slug
        config = {
            "appsec-rules": ["crowdsecurity/base-config", f"./appsec-rules/shopware/{slug}.yaml"],
            "nuclei_template": f"{test_name}.yaml",
        }
        template = {
            "id": test_name,
            "info": {
                "name": f"Shopware regression: {slug}",
                "author": "shopware-rules-contributors",
                "severity": "info",
                "tags": "appsec-testing,shopware",
                "description": "Run only against the disposable hubtest nginx target; not a vulnerability scanner.",
            },
            # Every case must match. Internal matchers prevent partial success from
            # producing an event before all requests have passed their assertions.
            "flow": " && ".join(f"http({i + 1})" for i in range(len(cases))),
            "http": [],
        }
        for i, case in enumerate(cases):
            raw = f"{case['method']} {case['uri']} HTTP/1.1\nHost: {{{{Hostname}}}}\n"
            raw += "".join(f"{k}: {v}\n" for k, v in case["headers"].items())
            raw += "\n" + case["body"] + "\n"
            matcher = {"type": "status", "status": [403 if case["blocked"] else 200]}
            if i < len(cases) - 1:
                matcher["internal"] = True
            template["http"].append(
                {"raw": [raw], "redirects": False, "cookie-reuse": False, "matchers": [matcher]}
            )
        outputs[f".appsec-tests/{test_name}/config.yaml"] = dump(config)
        outputs[f".appsec-tests/{test_name}/{test_name}.yaml"] = dump(template)
    return outputs


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="Fail if committed generated files are stale")
    args = parser.parse_args()
    stale = []
    for name, content in generate().items():
        path = ROOT / name
        if args.check:
            if not path.exists() or path.read_text() != content:
                stale.append(name)
        else:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content)
    if stale:
        raise SystemExit("Stale generated files (run python scripts/generate.py):\n" + "\n".join(stale))


if __name__ == "__main__":
    main()
