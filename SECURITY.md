# Security Policy

Dexter is a pentest/vulnerability-scanning tool. It only ever scans targets
you've explicitly authorized (`dexter authorize <target>`) — see the
Authorization & Safety Model section in the README.

## Reporting a vulnerability in Dexter itself

If you find a security issue in Dexter's own code (not a finding Dexter
reports about a target you scanned), please open a private security advisory
on GitHub rather than a public issue:

https://github.com/kartikpagariya25/DEXTER/security/advisories/new

Include what you found, how to reproduce it, and the impact. We'll get back
to you as soon as we can.

## Supported versions

Only the latest release on `main` is supported.
