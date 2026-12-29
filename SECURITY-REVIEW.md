# Security Review — ClinicOS Senior Security Engineer Challenge

**Target:** NoscAi GmbH — ClinicOS
**Review date:** 29 December 2026
**Scope:** Synthetic TypeScript API route and AWS Terraform configuration
**Review approach:** Focused application security and infrastructure security review

---

## 1. Executive Summary

The reviewed snippets contain security weaknesses affecting authentication, SQL query construction, tenant isolation, sensitive data handling, and AWS infrastructure permissions.

The most significant risks are:

- Authentication can be bypassed because JWT tokens are decoded without signature verification.
- User-controlled input is interpolated directly into SQL statements.
- Document retrieval is not scoped to the authenticated user's practice, creating a cross-tenant access risk.
- S3 is configured with a public-read ACL.
- IAM permissions are excessively broad.
- PostgreSQL ingress accepts traffic from all IPv4 addresses.

In a multi-tenant medical SaaS environment, these weaknesses could expose patient-related documents, compromise tenant confidentiality, enable unauthorized data access, or increase the impact of a compromised application identity.

The proposed fixes are included in:

- `src/routes/documents.ts`
- `infra/documents_storage.tf`

The Terraform configuration passed `terraform validate` using AWS provider v6.75.0. The TypeScript remediation passed strict compilation and six isolated runtime security tests using a mocked database. Database integration testing and validation against the actual identity-provider configuration remain outstanding.

---

## 2. Scope and Methodology

### Files reviewed

| File | Technology | Review focus |
|---|---|---|
| `src/routes/documents.ts` | TypeScript, Express, JWT, SQL | Authentication, authorization, injection, data exposure, error handling |
| `infra/documents_storage.tf` | Terraform, AWS | S3 access, IAM permissions, network exposure |

### Review methodology

The review focused on:

1. Identifying externally controllable inputs.
2. Tracing authentication and authorization decisions.
3. Reviewing SQL query construction and data access boundaries.
4. Evaluating sensitive information returned or logged by the API.
5. Assessing cloud permissions and network exposure.
6. Providing concrete remediation that can be applied to the supplied snippets.

The assessment is limited to the supplied synthetic snippets. AWS account-level controls, application deployment settings, database configuration, and external identity-provider behavior were not available for inspection.

---

## 3. Prioritized Findings

### Severity overview

| Severity | Count |
|---|---:|
| Critical | 1 |
| High | 5 |
| Medium | 4 |
| Low | 0 |

### Findings table

| ID | Severity | Finding | Affected component |
|---|---|---|---|
| F-01 | Critical | JWT Signature Not Verified | TypeScript API |
| F-02 | High | SQL Injection in Document ID | TypeScript API |
| F-03 | High | Missing Tenant-Level Authorization | TypeScript API |
| F-04 | Medium | SQL Injection Through Sort Parameter | TypeScript API |
| F-05 | High | Public S3 Bucket ACL | AWS S3 |
| F-06 | High | Excessive IAM Permissions | AWS IAM |
| F-07 | High | PostgreSQL Open to All IPv4 Addresses | AWS Security Group |
| F-08 | Medium | Sensitive Document Data Exposure | TypeScript API |
| F-09 | Medium | Authorization Header Exposure in Logs | TypeScript API |
| F-10 | Medium | Internal Error and Stack Trace Disclosure | TypeScript API |

---

### F-01 — JWT Signature Not Verified

**Severity: Critical**

**Affected code:** `src/routes/documents.ts`, original lines 11–14.

**Observation**

The original implementation uses:

```typescript
const decoded: any = jwt.decode(token || "");

if (!decoded?.userId) {
  return res.status(401).json({ error: "Unauthorized" });
}
```

`jwt.decode()` parses the token payload but does not verify its signature, issuer, or authenticity.

**Exploitability**

An attacker can construct a JWT containing a `userId` claim without possessing a valid signing key. Because the application only checks whether the decoded payload contains `userId`, a forged token may satisfy the authentication check.

**Business impact**

An attacker may impersonate users and gain access to protected document functionality. In a medical SaaS platform, this creates a risk of unauthorized access to clinical documents and tenant information.

**Recommendation**

- Use `jwt.verify()` rather than `jwt.decode()` for authentication.
- Explicitly restrict accepted signing algorithms.
- Validate issuer and audience.
- Require essential claims, including expiration.
- Remove hardcoded fallback signing secrets.
- Keep signing keys in an appropriate secrets-management system.

**Remediation**

Implemented in `src/routes/documents.ts` using signature verification, HS256 algorithm restriction, issuer and audience validation, and claim validation.

The selected algorithm and claim structure must match the actual identity provider configuration.

---

### F-02 — SQL Injection in Document ID

**Severity: High**

**Affected code:** Original `src/routes/documents.ts`, SQL statement around lines 18–22.

**Observation**

The document identifier is inserted directly into the SQL query:

```typescript
WHERE id = '${req.params.docId}'
```

**Exploitability**

The document ID is controlled by the HTTP request. Since it is concatenated into the SQL statement, specially crafted input can alter the intended query structure.

The exact impact depends on the database driver, database permissions, and SQL execution context.

**Business impact**

Successful exploitation could manipulate the intended SQL query and expose document records beyond the requested resource. The exact impact depends on the database driver, SQL execution context, and database permissions. The supplied snippet does not establish that database modification is possible.

**Recommendation**

- Use parameterized SQL queries.
- Validate identifiers according to the actual database schema.
- Apply database least privilege.
- Avoid constructing SQL statements using untrusted values.

**Remediation**

Implemented using positional parameters:

```typescript
WHERE id = $1
  AND practice_id = $2
```

The document ID is passed separately as a query parameter.

---

### F-03 — Missing Tenant-Level Authorization

**Severity: High**

**Affected code:** Original document retrieval SQL query.

**Observation**

The original query filters documents only by document ID:

```sql
WHERE id = '${req.params.docId}'
```

It does not restrict the result to the authenticated user's practice.

**Exploitability**

If an authenticated user can obtain or guess another practice's document identifier, the endpoint has no tenant-level condition preventing that document from being returned.

This is a cross-tenant object-level authorization weakness.

**Business impact**

A user belonging to one medical practice may access documents belonging to another practice.

Potential consequences include:

- Exposure of patient-related information.
- Breach of tenant confidentiality.
- Regulatory and contractual consequences.
- Loss of customer trust.

**Recommendation**

- Enforce tenant authorization at the data-access layer.
- Include the authenticated tenant identifier in every relevant document query.
- Validate user-to-practice membership when users can access multiple practices.
- Consider database-level row-level security as an additional control.

**Remediation**

Implemented with:

```sql
WHERE id = $1
  AND practice_id = $2
```

The tenant identifier is taken from the verified JWT claims.

**Important assumption:** The identity provider must issue trustworthy `practiceId` claims. If users can belong to multiple practices, the application must validate the selected practice against server-side membership records rather than blindly trusting a client-selected tenant.

---

### F-04 — SQL Injection Through Sort Parameter

**Severity: Medium**

**Affected code:** Original `src/routes/documents.ts`, lines 17 and 22.

**Observation**

The sort column is obtained directly from the query string:

```typescript
const sortCol = (req.query.sort as string) || "created_at";
```

It is then interpolated into the SQL statement:

```sql
ORDER BY ${sortCol} DESC
```

**Exploitability**

Unlike ordinary SQL values, SQL identifiers such as column names generally cannot be safely supplied using standard value placeholders.

Direct interpolation allows an attacker to influence the SQL expression used for sorting.

The exact exploitability depends on database parsing behavior and the SQL driver.

**Business impact**

An attacker may manipulate query behavior, cause database errors, or potentially alter the intended SQL statement.

**Recommendation**

Use an explicit allowlist of permitted sort columns.

**Remediation**

Implemented using a fixed `Map`:

```typescript
const SORT_COLUMNS = new Map<string, string>([
  ["created_at", "created_at"],
  ["title", "title"],
]);
```

Only predefined column names are inserted into the SQL statement.

---

### F-05 — Public S3 Bucket ACL

**Severity: High**

**Affected code:** Original `infra/documents_storage.tf`, S3 ACL resource.

**Observation**

The bucket ACL is explicitly configured as:

```hcl
acl = "public-read"
```

**Exploitability**

This configuration requests public read access through the bucket ACL. Whether that access becomes effective also depends on S3 Block Public Access settings and other account-level controls.

**Business impact**

If public access is effective, documents stored in the bucket may be accessible without normal application authentication.

For medical SaaS, this could expose sensitive documents and create a significant confidentiality incident.

**Recommendation**

- Disable ACL-based access control.
- Enforce S3 Block Public Access.
- Use bucket policies and IAM policies for controlled access.
- Require encrypted transport.
- Review account-level public-access settings.

**Remediation**

Implemented with:

- `aws_s3_bucket_public_access_block`
- `aws_s3_bucket_ownership_controls`
- `BucketOwnerEnforced`
- An HTTPS-only bucket policy

The bucket is configured without public-read ACL access.

---

### F-06 — Excessive IAM Permissions

**Severity: High**

**Affected code:** Original `infra/documents_storage.tf`, IAM policy.

**Observation**

The original policy grants:

```hcl
Action = ["s3:*", "kms:*", "rds:*"]
Resource = "*"
```

**Exploitability**

If this policy is attached to the document service's runtime identity, compromise of that identity could provide access to a broad range of S3, KMS, and RDS operations across resources allowed by the account's effective permissions.

**Business impact**

A compromised service identity could potentially access unrelated storage, interfere with encryption-key operations, or affect database resources.

This increases the potential blast radius of an application compromise.

**Recommendation**

- Apply least-privilege IAM permissions.
- Scope actions to required operations.
- Restrict resources to the relevant bucket and objects.
- Grant KMS and RDS permissions separately only when justified.
- Review policy attachment and effective permissions.

**Remediation**

The replacement policy grants only:

- `s3:ListBucket` on the specific bucket.
- `s3:GetObject` on objects in that bucket.
- `s3:PutObject` on objects in that bucket.
- `s3:AbortMultipartUpload` on objects in that bucket.

No wildcard KMS or RDS permissions remain.

**Limitation:** The supplied snippet does not include the application IAM role, so policy attachment and runtime identity permissions could not be verified.

---

### F-07 — PostgreSQL Open to All IPv4 Addresses

**Severity: High**

**Affected code:** Original `infra/documents_storage.tf`, PostgreSQL security group.

**Observation**

The original ingress rule allows:

```hcl
cidr_blocks = ["0.0.0.0/0"]
```

for TCP port 5432.

**Exploitability**

The security group permits inbound PostgreSQL traffic from any IPv4 source at the security-group rule level.

Actual reachability depends on subnet routing, public IP assignment, network ACLs, and other AWS network controls.

**Business impact**

If the database is reachable from untrusted networks, attackers may attempt credential attacks, exploit database vulnerabilities, or access exposed database services.

**Recommendation**

- Remove unrestricted ingress.
- Permit PostgreSQL only from the application workload's security group.
- Keep the database in private subnets.
- Apply database authentication and encryption controls.

**Remediation**

The new Terraform configuration accepts an application security group ID and restricts PostgreSQL ingress to that security group.

---

### F-08 — Sensitive Document Data Exposure

**Severity: Medium**

**Affected code:** Original document SELECT statement and API response.

**Observation**

The original query retrieves:

```sql
SELECT id, practice_id, title, storage_key, notes
```

The API then returns the complete database row:

```typescript
return res.json({
  document: result.rows[0],
  requestedBy: decoded,
});
```

**Exploitability**

The endpoint exposes internal storage references and document notes to any caller who passes the original authentication check.

The sensitivity of individual notes and storage references depends on the actual data model, but clinical notes may contain sensitive patient information.

**Business impact**

Unnecessary exposure of document metadata and clinical information increases the impact of authentication or authorization failures.

Storage references may also reveal internal storage organization.

**Recommendation**

- Return only fields required by the API consumer.
- Keep storage keys and internal metadata server-side.
- Avoid returning raw JWT claims.
- Apply response schemas and field-level access controls.

**Remediation**

The replacement query returns only:

```sql
SELECT id, title, created_at
```

The API no longer returns the decoded token payload.

---

### F-09 — Authorization Header Exposure in Logs

**Severity: Medium**

**Affected code:** Original `src/routes/documents.ts`, error handler.

**Observation**

The original error handler logs all request headers:

```typescript
console.error("Document fetch failed:", err, req.headers);
```

**Exploitability**

The Authorization header may contain a bearer token. Logging request headers can therefore expose active credentials to anyone with access to the relevant logging system.

Actual exposure depends on log access controls, retention, and downstream processing.

**Business impact**

A leaked bearer token may allow an attacker to impersonate a user until the token expires or is revoked.

This may enable unauthorized access to medical documents and tenant data.

**Recommendation**

- Never log Authorization headers or raw credentials.
- Use structured, sanitized logging.
- Restrict log access and retention.
- Implement token revocation and short-lived access tokens where appropriate.

**Remediation**

The updated error handler logs only a limited error classification and does not include request headers or raw error contents.

---

### F-10 — Internal Error and Stack Trace Disclosure

**Severity: Medium**

**Affected code:** Original `src/routes/documents.ts`, error response.

**Observation**

The original implementation returns:

```typescript
return res.status(500).json({
  error: err.message,
  stack: err.stack
});
```

**Exploitability**

An attacker can trigger an error condition and receive internal exception details in the HTTP response.

Depending on the error, this may reveal implementation details, database behavior, internal paths, or other diagnostic information.

**Business impact**

Detailed error information can help attackers understand internal application behavior and improve subsequent attacks.

**Recommendation**

- Return generic error messages to clients.
- Keep diagnostic details in protected server-side logs.
- Avoid returning stack traces in production responses.

**Remediation**

The updated route returns a generic `Internal server error` response and keeps logging limited to an error classification.

---

## 4. Concrete Remediation

### 4.1 TypeScript API

The complete remediated implementation is provided in:

`src/routes/documents.ts`

Key changes:

| Security area | Original behavior | Remediated behavior |
|---|---|---|
| Authentication | JWT decoded without verification | JWT signature and claims verified |
| JWT configuration | Hardcoded fallback secret | Required environment configuration |
| SQL values | Direct string interpolation | Parameterized query |
| SQL identifiers | Unrestricted sort input | Explicit allowlist |
| Tenant isolation | Document ID only | Document ID and practice ID |
| Data exposure | Internal fields and decoded claims returned | Minimal response fields |
| Logging | Raw errors and request headers | Sanitized error classification |
| Error handling | Stack trace returned | Generic client response |

**JWT configuration assumptions**

The supplied fix assumes:

- HS256 signing.
- A configured JWT issuer.
- A configured JWT audience.
- Required `userId`, `practiceId`, and `exp` claims.
- A trusted identity provider that issues these claims.

The actual algorithm, key management, issuer, audience, and tenant membership model must be aligned with the real ClinicOS authentication architecture.

### 4.2 AWS Terraform

The complete hardened configuration is provided in:

`infra/documents_storage.tf`

Key changes:

| Security area | Original behavior | Remediated behavior |
|---|---|---|
| S3 ACL | Public read | ACL-based access disabled |
| S3 public access | No explicit bucket-level restrictions in snippet | Public access block enabled |
| Encryption | Not explicitly configured | SSE-S3 enabled |
| Transport | No explicit HTTPS-only policy | Insecure transport denied |
| IAM | Broad S3, KMS, RDS permissions | Scoped S3 actions |
| PostgreSQL | `0.0.0.0/0` ingress | Application security group only |

**Deployment considerations**

Before applying the configuration in a real environment:

1. Supply the correct application security group ID.
2. Confirm the application requires both S3 read and write permissions.
3. Attach the IAM policy to the correct runtime role through the actual deployment configuration.
4. Confirm whether customer-managed KMS encryption is required.
5. Review existing bucket policies, account-level public access settings, and network routing.
6. Confirm whether document object prefixes should provide additional tenant-level restrictions.

The current IAM policy is bucket-scoped, not tenant-scoped. Application authorization and database-level isolation remain necessary.

---

## 5. AI Security Agent Concept

An AI-powered Security Engineering Agent could act as an intelligent layer across the organization's existing security tools and engineering workflows, helping teams identify, investigate, prioritize, and remediate security risks. Building on practical experience with AI-driven security automation, the proposed architecture would combine LLM-based reasoning, retrieval-augmented generation (RAG), deterministic security tools, and modular workflows to support different security activities without relying on AI-generated decisions alone. Initial capabilities could focus on application and infrastructure security, including source code reviews, API security assessments, dependency and secret scanning, Terraform and cloud configuration analysis, with PR-triggered CI/CD reviews as an initial integration point. The agent could then correlate vulnerability intelligence, affected assets, security findings, and relevant application context to assess exploitability and business impact, helping teams prioritize remediation rather than simply generating lists of vulnerabilities. Its analysis could be informed by an internal security knowledge base and established frameworks such as OWASP, MITRE ATT&CK, CIS, and NIST, producing evidence-backed findings and actionable remediation guidance. Reliability and governance would be addressed through deterministic validation, confidence assessment, finding deduplication, role-based access control, audit logging, and human approval before sensitive or disruptive actions are executed. The platform could be introduced incrementally by integrating with existing tools and workflows, then expanded into vulnerability management, threat analysis, and security operations according to the organization's actual security priorities.

---

## 6. Validation and Limitations

### Terraform validation

The following checks were performed:

| Check | Result |
|---|---|
| Terraform CLI availability | Available; v1.16.3 |
| `terraform fmt -check` | Passed |
| `terraform init -backend=false -input=false` | Successful |
| AWS provider installation | hashicorp/aws v6.75.0 |
| `terraform validate` | Passed |

The generated `infra/.terraform.lock.hcl` records the provider selection and should be retained with the submitted Terraform files.

No `terraform apply` or AWS deployment was performed.

### TypeScript validation

The supplied challenge does not include a `package.json`, `tsconfig.json`, or application dependencies. To validate the remediation without modifying the challenge repository, an isolated test environment was created outside the repository.

| Check | Result |
|---|---|
| Node.js | v24.10.0 |
| npm | v11.6.1 |
| TypeScript compiler | v5.7.3; strict compilation passed |
| Express / jsonwebtoken dependencies | Installed in isolated test environment |
| Runtime test: missing JWT rejection | Passed |
| Runtime test: forged JWT rejection | Passed |
| Runtime test: valid JWT acceptance and tenant filter | Passed |
| Runtime test: parameterized document ID | Passed |
| Runtime test: unsupported sort rejection | Passed |
| Runtime test: allowlisted sort acceptance | Passed |

All six runtime security tests passed using a mocked database implementation. These tests verify route behavior under the tested scenarios; they do not constitute database integration tests or prove tenant membership and document-level authorization against a production identity and data model.

The isolated test harness and its dependencies were kept outside the submission repository. No application database or live service was available for integration testing.

### Scope limitations

The review did not include:

- Live AWS account configuration.
- Actual IAM role attachments and effective permissions.
- S3 account-level Block Public Access settings.
- Database network routing and subnet configuration.
- Database schema and constraints.
- Identity-provider configuration and actual JWT claim structure.
- Application-wide middleware and authorization logic.
- Runtime penetration testing.

These limitations are important when interpreting severity and exploitability. Findings that depend on external controls are explicitly qualified in the relevant sections.

---

## 7. Conclusion

The original snippets contain multiple security weaknesses that could affect authentication integrity, tenant isolation, sensitive document confidentiality, and cloud infrastructure security.

The most urgent remediation priorities are to enforce JWT signature verification, parameterize SQL queries, apply tenant-level authorization, remove public S3 access, reduce IAM permissions, and restrict database ingress.

The proposed changes address the visible weaknesses in the supplied snippets while identifying assumptions that must be confirmed against the real application architecture.

The Terraform configuration passed static validation. The TypeScript remediation passed strict compilation and six isolated runtime security tests. Database integration, production identity-provider validation, and live infrastructure testing remain outstanding.
