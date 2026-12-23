#!/bin/bash
# Usage: check-all.sh <worktree>. Runs every formal validator, 4 at a time, one line each.
# Validators under formal/models/ import a sibling module (replay.py): they run without -I, as their deliverable states.
cd "$1" || exit 2
export PYTHONDONTWRITEBYTECODE=1
{ find formal -name 'check_*.py'; echo formal/governance/tools-pin/validate_registry.py; } |
  xargs -P4 -I{} sh -c 'case {} in formal/models/*) iso="" ;; *) iso="-I" ;; esac; o=$(python3 -B $iso {} 2>&1); rc=$?; echo "rc=$rc {} : $(echo "$o" | grep -iE "errors?[:=]|failures=" | tail -1)"' | sort
