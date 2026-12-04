#!/usr/bin/env python3
"""Fail-closed local and CI release preflight; does not read any signing key."""
import argparse
import json
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[1]
VERSION = re.compile(r"[0-9]+\.[0-9]+\.[0-9]+\Z")


def validate(root, tag=None):
    conf = json.loads((root / 'src-tauri/tauri.conf.json').read_text(encoding='utf-8-sig'))
    version = conf['version']
    if not isinstance(version, str) or not VERSION.fullmatch(version):
        raise ValueError('Invalid release version')
    cargo = (root / 'src-tauri/Cargo.toml').read_text(encoding='utf-8')
    mix = (root / 'backend/mix.exs').read_text(encoding='utf-8')
    if re.findall(r'^version = "([^"]+)"$', cargo, re.M) != [version]:
        raise ValueError('Cargo version mismatch')
    if re.findall(r'^\s*version: "([^"]+)",\s*$', mix, re.M) != [version]:
        raise ValueError('Mix version mismatch')
    if tag is not None and tag != 'v' + version:
        raise ValueError('Git tag does not match configured release version')
    return version


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--tag')
    args = parser.parse_args()
    version = validate(ROOT, args.tag)
    print(f'Release preflight passed for {version}; version sync verified.')


if __name__ == '__main__':
    main()
