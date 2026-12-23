#!/bin/bash
# Usage: check-all.sh <worktree>. Runs every formal validator, 4 at a time, prints only those not at zero.
cd "$1" || exit 2
export PYTHONDONTWRITEBYTECODE=1
{ find formal -name 'check_*.py'; echo formal/governance/tools-pin/validate_registry.py; } |
  xargs -P4 -I{} sh -c 'o=$(python3 -B -I {} 2>&1); rc=$?; echo "rc=$rc {} : $(echo "$o" | grep -iE "errors?[:=]|failures=" | tail -1)"' | sort
