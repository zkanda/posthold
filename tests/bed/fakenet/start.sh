#!/bin/sh
socat TCP-LISTEN:25,fork,reuseaddr EXEC:/usr/local/bin/greet.sh &
exec unbound -d -c /etc/unbound/unbound.conf
