# Security

Use this tool locally on authorized sites. It is not designed for hosting as a public multi-tenant service. Never feed it secret-bearing URLs. Do not include credentials, customer information, or live exploit details in public issue reports. Report potential vulnerabilities privately to the repository maintainer. Avoid posting sensitive details in public issues.

The tool does not render JavaScript, authenticate, or bypass access restrictions. It performs bounded GET requests within the specified origin, inspects the returned text, and stops after HTTP 429. These safeguards are not a sandbox; only run trusted code and audit authorized sites.
