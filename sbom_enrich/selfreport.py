"""Versions reported by the libraries themselves, asked inside the image (probe.py).

Asking means importing the image's code, so the caller runs probe.py in a container of the image that can't do
harm: no network, an unprivileged user, a read-only file system, limited memory and time, removed afterwards. For
example:

    docker run --rm --network none --user 65534:65534 --read-only --tmpfs /tmp -e HOME=/tmp --memory 2g \\
      --entrypoint python3 -v "$(sbom-enrich probe-path):/probe.py:ro" <image> -I /probe.py > self-report.json

Only where running the image is acceptable: at build time, by whoever builds it. A scanner of someone else's
running services should rather use the result the builder published.
"""

import json
import os

from .sbom import Component

PROBE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "probe.py")


def load(path: str) -> tuple[list[Component], list[dict]]:
    """(components, errors) from probe.py's output."""
    with open(path) as f:
        data = json.load(f)
    comps, errors = [], []
    for item in data:
        if "error" in item:
            errors.append(item)
            continue
        comps.append(Component(item["name"], item["version"], "self-report",
                               f"{item['module']} reports {item['name']} {item['version']}",
                               locations=list(item.get("files") or [])))
    return comps, errors
