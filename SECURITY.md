# Security Policy

## Purpose

This document describes the security practices used in the SDLC Security Demonstration Project.

## Supported Version

The current project version is maintained for educational and demonstration purposes.

## Security Measures

The application uses the following security controls:

- Passwords are stored as hashes.
- CSRF protection is enabled for forms.
- SQL queries use parameterized statements.
- Authentication is required to access protected pages.
- Security-related HTTP response headers are configured.
- Session cookies use HttpOnly and SameSite attributes.
- Debug mode is disabled.
- The application uses environment variables for secret configuration.

## Vulnerability Assessment

Security testing is performed using:

- Bandit for Python static analysis.
- Semgrep for additional source code analysis.
- pip-audit for dependency vulnerability checks.
- OWASP ZAP for dynamic application security testing.
- pytest for automated functional and security tests.

## Reporting a Vulnerability

If a security issue is discovered:

1. Record the affected component and the steps required to reproduce the issue.
2. Assess the potential impact and severity.
3. Document the finding in the security risk register.
4. Apply an appropriate remediation.
5. Repeat the relevant security tests.
6. Record the final status in the audit documentation.

## Scope and Limitations

This is an educational demonstration application. It is not intended for production use without additional security review, HTTPS configuration, deployment hardening, monitoring, and maintenance.

## Responsible Use

Testing should only be performed against systems for which permission has been granted.
