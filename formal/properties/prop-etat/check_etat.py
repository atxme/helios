#!/usr/bin/env python3
"""Checks PROP-ETAT: registry, document and invalid cases (registry_check.py)."""
import os
import sys

sys.dont_write_bytecode = True
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import registry_check  # noqa: E402

if __name__ == "__main__":
    sys.exit(registry_check.run(HERE, "PROP-ETAT", 9, sys.argv[1:]))
