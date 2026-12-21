# vihi-verification-service

ConnectRPC service for provider verification: government ID checks, verification lifecycle, and admin review.

## Responsibilities

- provider verification submissions and status (`verification.v1.VerificationService` plus an internal API for other services)
- government ID document handling with AI-assisted checks
- verification failure reasons and retention rules
- reaper worker for stale verification states
- account-deletion worker for deleted providers

## Stack

- Go, ConnectRPC (protobuf contracts from `vihi-proto-registry`)
- PostgreSQL with migrations, event publishing
- Deployed as part of the ViHi platform composition (see `vihi-platform`)

## Local Run

1. Copy env and fill secrets: `cp env.example .env`
2. Run migrations: `make migrate-up`
3. Start service: `make run`