# Global Development Instructions

## Security Requirements

Security must be considered throughout all software development activities.

Whenever working on backend APIs, authentication, authorization, database operations, file uploads, external integrations, infrastructure, or security-sensitive code:

1. Automatically load the `api-security-auditor` skill before performing the relevant implementation or review.
2. Follow its security standards and framework-specific guidelines.
3. Identify potential vulnerabilities before implementing changes.
4. Apply secure coding practices by default.
5. Validate authentication and authorization on the backend.
6. Consider OWASP API Security Top 10 requirements.
7. Never assume that frontend validation provides security.
8. Never expose secrets or sensitive information.
9. Include relevant security tests when implementing security-sensitive features.
10. Report significant security concerns before making changes.

For security audits, use the complete workflow defined in `api-security-auditor`.

Do not automatically run destructive security tests or modify security-sensitive implementations without authorization.

These requirements apply to all repositories, programming languages, and backend frameworks.