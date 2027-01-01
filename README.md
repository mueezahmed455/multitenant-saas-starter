# multitenant-saas-starter

[![CI](https://github.com/mueezahmed455/multitenant-saas-starter/actions/workflows/ci.yml/badge.svg)](https://github.com/mueezahmed455/multitenant-saas-starter/actions/workflows/ci.yml)

Minimal, zero-dependency reference for multi-tenant SaaS authorization and isolation using Node.js v24 native TypeScript and a companion PostgreSQL Row-Level Security (RLS) migration.

## Scope

Implemented today:
- **Tenant-scoped store** (`src/store.ts`): `TenantScopedStore` requires a valid `TenantContext` (`tenantId`, `userId`, `role`) on every operation, partitions records and memberships by `tenantId`, fails closed on missing/invalid context, returns frozen snapshots, and records every allowed/denied action in an immutable per-tenant audit log.
- **RBAC matrix** (`src/rbac.ts`): `owner`, `admin`, `member`, and `viewer` permissions with default-deny on unknown roles, prototype keys, and unknown permissions. Blocks privilege escalation (`admin` cannot assign, demote, or remove `owner`) and protects the last `owner` of a tenant.
- **Companion PostgreSQL RLS migration** (`sql/001_rls.sql`): `ENABLE ROW LEVEL SECURITY` and `FORCE ROW LEVEL SECURITY` keyed on `current_setting('app.tenant_id', true)::uuid`, tenant-scoped composite foreign keys on `resources` and `resource_comments`, and append-only triggers blocking `UPDATE`, `DELETE`, and `TRUNCATE` on `audit_logs`.
- **Cross-tenant isolation test suite** (`tests/isolation.test.ts`) and runnable walkthrough (`src/demo.ts`).

Out of scope (future adapters):
- Next.js UI, live PostgreSQL runtime wiring, Drizzle schema/ORM adapter, authentication/session provider, and Stripe billing integration.

## Security Boundary Note

`TenantScopedStore` enforces policy against the `TenantContext` it receives. Production adapters **must** derive `tenantId`, `userId`, and `role` from a verified server-side session and membership lookup—never from client request payloads—and run PostgreSQL queries under a `NOSUPERUSER NOBYPASSRLS` role using `SET LOCAL app.tenant_id = '<uuid>'` inside each transaction.

## Usage

Requires Node.js >= 24. No `npm install` needed.

```bash
npm test
npm run demo
```

## License

MIT — Copyright (c) 2027 Mueez Ahmed
