# Security Policy

Sentinel is experimental and has not been independently audited. Encryption
uses the audited age library and `verify` calls Aegis's own verification
code, but the way Sentinel wires them together has not been reviewed by
anyone else. The README's "Limits and planned fixes" section lists the known
gaps. Do not rely on Sentinel for evidence where a failure could put someone
at risk.

To report a vulnerability, open a private security advisory on GitHub rather
than a public issue.
