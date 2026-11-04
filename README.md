# DialcaVault

**Self-hosted Secrets & Configuration Management Platform**

DialcaVault is a self-hosted and local-first platform for managing application configurations and secrets. It provides centralized storage, encryption, environment management, versioning, and secure configuration delivery through a web dashboard, REST API, and CLI.

The goal is to simplify how developers manage application configuration across development, staging, and production environments without manually maintaining multiple `.env` files.

## Overview

Managing configuration across multiple projects and environments can become difficult:

- Environment variables scattered across different `.env` files.
- Duplicated secrets and configuration values.
- Inconsistent development, staging, and production configurations.
- Manual credential updates and rotation.
- Lack of configuration history and traceability.
- Difficulty distributing secrets securely across applications and environments.

DialcaVault addresses these problems by providing a centralized configuration management system with support for local and self-hosted deployments.

## Core Features

### Configuration Management
- Centralized configuration storage.
- Project and component organization.
- Environment-specific configurations.
- Shared variables across environments.
- Environment overrides and inheritance.
- Configuration validation and required variables.

### Secrets Management
- Encrypted secret storage.
- Secure secret retrieval.
- Key management and rotation.
- Access control and audit logging.

### Configuration Delivery
- CLI-based configuration retrieval.
- Direct environment variable injection into processes.
- `.env` file generation.
- REST API integration.
- Environment-aware configuration resolution.

### Versioning
- Configuration snapshots.
- Change history.
- Version comparison.
- Configuration restoration.

### Deployment Modes
- **Local mode:** Manage configurations on a local machine using SQLite.
- **Server mode:** Run a self-hosted instance using PostgreSQL, with support for multiple users and organizations.

## Configuration Hierarchy

DialcaVault supports hierarchical configuration management.

```text
Organization
└── Project
    ├── Shared
    ├── Backend
    │   ├── Development
    │   ├── Staging
    │   └── Production
    └── Frontend
        ├── Development
        ├── Staging
        └── Production
```

Shared variables can be inherited by individual components and environments. More specific definitions override inherited values.

The resolved configuration is generated according to a deterministic precedence policy.

## CLI

The CLI provides a convenient interface for managing and consuming configurations.

Planned commands:

```bash
# Authenticate
dialcavault login

# Select a project
dialcavault project use my-project

# Execute a process with injected configuration
dialcavault run --env development -- npm run dev

# Export configuration to a .env file
dialcavault pull --env development

# Push local configuration changes
dialcavault push --env development

# Inspect available variables
dialcavault secrets list
```

The CLI is intended to integrate with existing development workflows without requiring application code changes.

## Architecture

DialcaVault follows a modular monolith architecture based on Hexagonal Architecture (Ports and Adapters).

The application separates domain logic, application use cases, infrastructure, and external interfaces.

```text
                 Web Dashboard
                       |
                       v
CLI ------------> HTTP API
                       |
                       v
                Application Core
                       |
                 Domain Layer
                       |
              Ports / Interfaces
                 /         \
                v           v
           SQLite       PostgreSQL
```

The web dashboard and CLI interact with the same application core, avoiding duplicated business logic.

## Technology Stack

| Component | Technology |
|---|---|
| Backend | Go |
| Frontend | Vue 3 |
| Frontend language | TypeScript |
| Frontend tooling | Vite |
| CLI | Go |
| Local database | SQLite |
| Server database | PostgreSQL |
| API | REST |
| API specification | OpenAPI |
| Database queries | SQL + sqlc |
| Migrations | golang-migrate |
| Deployment | Docker |

## Security

Security is a core requirement of DialcaVault.

Planned security mechanisms include:

- AES-256-GCM for secret encryption.
- Envelope encryption for data encryption key management.
- Argon2id for password hashing.
- TLS for network communication.
- Role-Based Access Control (RBAC).
- Audit events without exposing secret values.
- Secure key storage and rotation.

Cryptographic implementation details and key lifecycle policies will be documented as part of the security architecture.

**Important:** Secrets must never be exposed through frontend bundles, logs, API error messages, or unprotected configuration exports.

## Development Roadmap

- [x] Initial project definition and technology selection.
- [x] Repository initialization.
- [ ] Architecture documentation.
- [ ] Vault domain model.
- [ ] Cryptographic engine.
- [ ] Vault initialization and unlocking.
- [ ] SQLite persistence adapter.
- [ ] PostgreSQL persistence adapter.
- [ ] Projects and environment management.
- [ ] Shared configuration and environment overrides.
- [ ] Configuration versioning.
- [ ] CLI implementation.
- [ ] REST API.
- [ ] Vue dashboard.
- [ ] Self-hosted deployment.
- [ ] CI/CD integrations.

## Project Structure

```text
dialcavault/
├── apps/
│   └── web/
├── cmd/
│   └── dialcavault/
├── internal/
│   ├── domain/
│   ├── application/
│   ├── infrastructure/
│   └── adapters/
│       ├── inbound/
│       └── outbound/
├── migrations/
│   ├── sqlite/
│   └── postgres/
├── api/
├── deployments/
├── docs/
│   ├── architecture/
│   ├── decisions/
│   └── security/
├── scripts/
└── README.md
```

## License

DialcaVault is licensed under the MIT License.

See [LICENSE](LICENSE) for more information.

---

**DialcaVault — Your configurations. Your secrets. Your control.**