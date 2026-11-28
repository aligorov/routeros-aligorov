#!/bin/sh
set -eu
url=$(/usr/bin/awg-ctl config health-url)
exec wget -q -T 3 -O /dev/null "$url"
