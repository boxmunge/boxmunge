#!/bin/sh
# Run inside the web container after every deploy. Exit 0 when healthy.
set -u

if python -c "import urllib.request as u; u.urlopen('http://127.0.0.1:8000/health', timeout=5)" 2>/dev/null; then
    exit 0
fi
echo "smoke: web did not answer at /health" >&2
exit 1
