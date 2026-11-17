#!/bin/sh
# The intranet web server (nginx). Access and error logs go to the ADIS sensor as syslog
# (infrastructure/demo/config/nginx.conf).
set -eu
ip route replace default via 10.66.20.254
mkdir -p /srv/www/reports /srv/www/hr /srv/www/news
page() { printf '<!doctype html><title>%s</title><h1>%s</h1><p>corp.lab intranet</p>\n' "$2" "$2" > "$1"; }
page /srv/www/index.html "Corp intranet"
page /srv/www/reports/index.html "Quarterly reports"
page /srv/www/hr/policy.html "HR policy"
page /srv/www/news/index.html "Company news"
exec nginx -c /etc/demo/nginx.conf -g 'daemon off;'
