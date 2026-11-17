# ADIS Phase 1 copy

This is the current primary project's Phase 1 sensing and ingestion implementation,
extracted according to pentra.pdf section 2 (pages 4-5).

Start with [the Arabic copy notes](START_HERE_AR.md) and [development commands](docs/DEVELOPMENT.md).
Architecture: [Phase 1 only](docs/ARCHITECTURE.md).
Interactive code map: [Arabic architecture guide and source atlas](docs/code-map/README_AR.md)
([all Mermaid diagrams](docs/code-map/DIAGRAMS_AR.md)); launch with
`./scripts/view-architecture.ps1`.

Demo for a presentation: a simulated network on Docker, `python scripts/demo_network.py up`
([Arabic guide](docs/DEMO_NETWORK_AR.md)).

Applications: `apps/agent`, `apps/api`, `apps/normalizer`.
Packages: `config`, `database`, `events`, `kafka`, `observability`, `redis`.
Database: `agents`, `security_events` and `alembic_version`.

The original 17/19 report is historical source evidence; this narrowed copy is validated separately.
The copy includes the complete Phase 1 database code and schema, but no live PostgreSQL data dump.
