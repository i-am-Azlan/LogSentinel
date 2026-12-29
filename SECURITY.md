# Security Policy

## Supported Versions

Security fixes are applied to the latest release of LogSentinel.

## Reporting a Vulnerability

Please do not disclose unpatched security vulnerabilities through public GitHub issues.

Use GitHub's private vulnerability reporting feature to submit a report to the repository maintainers.

When reporting a vulnerability, please include:

- A description of the vulnerability.
- The affected LogSentinel version.
- Steps to reproduce the issue.
- Its potential security impact.

The maintainers will review the report, investigate the issue, and coordinate any necessary remediation before public disclosure.

## Security Scope

LogSentinel provides file-integrity monitoring using cryptographic hashing and authenticated baseline manifests.

It is not a complete intrusion-detection or endpoint-security solution. Its security guarantees assume that the host operating system, execution environment, and protected authentication secrets remain trusted.

LogSentinel does not guarantee protection against a fully compromised host or an attacker with equivalent privileges.