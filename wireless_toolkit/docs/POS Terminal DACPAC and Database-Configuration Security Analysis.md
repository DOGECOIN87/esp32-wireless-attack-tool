# POS Terminal DACPAC and Database-Configuration Security Analysis

## What the artifact is likely to be

The report identifies `C:\Program Files\bin\Games\Standalone.dacpac`, approximately 107 KB, on the gaming/POS terminal. A DACPAC is normally a SQL Server Data-tier Application deployment package. It commonly contains database schema metadata, object definitions, deployment scripts, permissions, and sometimes seed/reference data. Its presence does **not** prove that it contains the live database, player balances, credentials, or payout values. Those may instead reside in a SQL Server instance, application configuration, a separate database file, or a remote service.

## Potential security implications

### 1. Sensitive schema and business-logic disclosure

The package may reveal table names, stored procedures, views, roles, triggers, configuration objects, and relationships. In a gaming/POS environment, that can expose how tickets, denominations, transactions, jackpots, terminals, or audit records are represented. Even without live data, schema disclosure reduces the effort required to understand the application’s trust boundaries.

### 2. Embedded secrets or connection material

Deployment scripts, post-deployment scripts, project metadata, or custom SQL may contain connection strings, usernames, service endpoints, certificates, API tokens, encryption settings, or test credentials. A DACPAC is not a secure secret store. Any secret found must be treated as exposed and rotated through the vendor-approved process; do not copy live credentials into a report.

Connection material may also be outside the DACPAC, in application `.config` files, service definitions, registry settings, environment variables, database client aliases, scheduled tasks, or the application’s own configuration format. The DACPAC should therefore be reviewed together with the approved configuration inventory, not in isolation.

### 3. Unauthorized deployment or schema tampering

If the package or its containing directory is writable by the runtime account, a local user could replace or modify the deployment artifact. A later maintenance or recovery operation might then deploy altered schema, permissions, stored procedures, triggers, or seed data. This is an integrity and supply-chain risk even if the DACPAC contains no secrets.

The package should be covered by file-integrity monitoring, vendor signature/hash validation where available, restrictive ACLs, controlled change management, and a known-good golden copy stored outside the terminal.

### 4. Excessive database permissions

Schema definitions and deployment scripts may create broad roles, grant permissions to application accounts, enable unsafe ownership chaining, or configure a service account with more access than required. The risk is higher if the POS application, jackpot components, reporting tools, and maintenance utilities share one database principal.

Verify least privilege, separate runtime and maintenance identities, restrict DDL rights, remove unused users and logins, and prevent ordinary terminal users from accessing SQL administration tools or deployment commands.

### 5. Sensitive seed or test data

Some DACPACs include seed/reference data or post-deployment inserts. These may contain test accounts, default passwords, terminal identifiers, connection endpoints, denomination tables, audit settings, or other operational values. Seed data must be reviewed for production secrets and for values that could alter business rules.

A DACPAC should not be assumed to contain current transactional records. Confirm whether the live database is local or remote and whether the package is used during normal startup, maintenance, recovery, or only development/build processes.

### 6. Availability and recovery risk

A malformed or incompatible package could cause deployment failure, schema drift, service interruption, or an inconsistent application/database state. In a POS and gaming environment, this could affect sales, ticketing, reconciliation, or reporting. Maintain a tested backup and rollback plan before any schema comparison or deployment activity.

## What the current report establishes—and does not establish

The current evidence establishes that the DACPAC is present in the Games directory and is readable enough to be identified by name and size. It does not establish that the file is writable, that it contains live data, that it is deployed automatically, that it contains credentials, or that the database is SQL Server rather than a separate application-managed store.

No CVE can be assigned merely because a DACPAC exists. Vulnerability matching would require the actual database engine and version, SQL Server components, client drivers, application code, and deployment path. The more immediate findings are information disclosure, weak ACLs, tampering, over-privileged database accounts, secrets exposure, and unsafe recovery/deployment procedures.

## Defensive offline review checklist

Perform review on a forensic copy or isolated analysis workstation:

1. Preserve the original hash, file metadata, ACLs, owner, and source path.
2. Confirm the file type and package structure using approved tooling; do not deploy it to production.
3. Inventory schema objects, roles, permissions, deployment scripts, pre/post-deployment scripts, seed data, and custom SQL.
4. Search the extracted review copy for connection strings, passwords, tokens, private keys, certificate material, endpoint URLs, test accounts, and default credentials. Record only redacted findings.
5. Identify whether tables or scripts reference tickets, transactions, cash, denominations, jackpots, terminal IDs, or audit logs.
6. Determine which application or maintenance process consumes the package and whether that process runs under an administrative identity.
7. Check the Games directory and package ACLs. The runtime account should not be able to replace the package or application binaries.
8. Compare the package hash and schema against the vendor’s approved golden release.
9. Review database authentication mode, service account rights, network listeners, encryption in transit, backup protection, and audit logging.
10. Test restore/deployment only in a vendor-approved lab or clone, with financial functions disabled and a rollback image available.

## Priority controls

The highest-value controls are to remove the DACPAC from the public runtime path unless it is operationally required, store deployment packages in an administrator-controlled repository, enforce application allowlisting, restrict SQL administration and deployment rights, rotate any exposed secrets, enable database and file-integrity auditing, and maintain a verified offline recovery copy.

## Bottom line

`Standalone.dacpac` is best treated as a potentially sensitive **deployment and integrity artifact**, not automatically as a database dump. Its presence may disclose application structure and may expose secrets or business rules if poorly built, while a writable copy could enable unauthorized schema or configuration changes during maintenance. The archive does not provide enough evidence to determine which of those conditions is present; an offline, read-only review and authenticated database/configuration inventory are required.
