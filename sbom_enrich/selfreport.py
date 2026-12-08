"""Versions reported by the libraries themselves, asked inside the image (probe.py).

Asking means importing the image's code, so the caller runs probe.py in a container of the image that can't do
harm: no network, an unprivileged user, a read-only file system, limited memory and time, removed afterwards. For
example:

    docker run --rm --network none --user 65534:65534 --read-only --tmpfs /tmp -e HOME=/tmp --memory 2g \\
      -i --entrypoint python3 <image> -I - < <(sbom-enrich probe) > self-report.json

Only where running the image is acceptable: at build time, by whoever builds it. A scanner of someone else's
running services should rather use the result the builder published.
"""

import json
from importlib import resources

from .sbom import Component


def probe_source() -> str:
    """probe.py's source (read as a resource: it works from a wheel used as a zip archive too)."""
    return resources.files(__package__).joinpath("probe.py").read_text()


def load(path: str) -> tuple[list[Component], list[dict]]:
    """(components, errors) from probe.py's output."""
    with open(path) as f:
        data = json.load(f)
    comps, errors = [], []
    for item in data:
        if "error" in item:
            errors.append(item)
            continue
        comps.append(
            Component(
                item["name"],
                item["version"],
                "self-report",
                f"{item['module']} reports {item['name']} {item['version']}",
                locations=list(item.get("files") or []),
            )
        )
    return comps, errors
