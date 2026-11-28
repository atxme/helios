#!/usr/bin/env python3
"""Run a command, print wall time, peak RSS of the largest descendant and exit code.

Usage: measure.py CMD [ARGS...]   (no /usr/bin/time in the image)
RSS comes from getrusage(RUSAGE_CHILDREN).ru_maxrss (KiB on Linux).
"""
import resource, subprocess, sys, time
t0 = time.monotonic()
rc = subprocess.call(sys.argv[1:])
dt = time.monotonic() - t0
rss = resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss
print(f"MEASURE wall_s={dt:.2f} maxrss_kib={rss} exit={rc}", file=sys.stderr)
sys.exit(rc)
