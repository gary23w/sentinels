#!/usr/bin/env python3
"""Render the DaemonSet for a local image of this source checkout's version."""
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def release_version():
    cargo = (ROOT / 'rust/Cargo.toml').read_text(encoding='utf-8')
    match = re.search(r'^version = "([^"]+)"$', cargo, re.M)
    if not match or not re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+(?:-[A-Za-z0-9][A-Za-z0-9.-]*)?', match[1]):
        raise SystemExit('The agent version is not a supported versioned image tag.')
    return match[1]


def main(arguments):
    version = release_version()
    if arguments == ['--version']:
        print(version)
        return
    if arguments:
        raise SystemExit('Usage: render-kubernetes.py [--version]')
    template = (ROOT / 'deploy/kubernetes-daemonset.yaml').read_text(encoding='utf-8')
    if template.count('@VERSION@') != 1:
        raise SystemExit('Expected exactly one image version in the DaemonSet template.')
    sys.stdout.write(template.replace('@VERSION@', version))


if __name__ == '__main__':
    main(sys.argv[1:])
