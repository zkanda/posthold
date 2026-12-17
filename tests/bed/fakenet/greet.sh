#!/bin/sh
# One SMTP greeting, then close: all that install's preflight checks.
printf '220 fake.example ESMTP\r\n'
read -r _
