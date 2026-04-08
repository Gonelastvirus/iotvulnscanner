# Workspace

## Overview

pnpm workspace monorepo using TypeScript + a standalone Python Flask web app for IoT vulnerability scanning.

## Stack

- **Monorepo tool**: pnpm workspaces
- **Node.js version**: 24
- **Package manager**: pnpm
- **TypeScript version**: 5.9
- **API framework**: Express 5
- **Database**: PostgreSQL + Drizzle ORM
- **Validation**: Zod (`zod/v4`), `drizzle-zod`
- **API codegen**: Orval (from OpenAPI spec)
- **Build**: esbuild (CJS bundle)

## IoT Vulnerability Scanner (Flask App)

Located in `iot-scanner/`. A standalone Python Flask web application.

### Stack
- **Backend**: Python 3.11 + Flask
- **Frontend**: HTML + Bootstrap 5 + Bootstrap Icons
- **Network scanning**: nmap + python-nmap
- **CVE lookup**: NVD API (services.nvd.nist.gov)

### Files
- `iot-scanner/app.py` — Flask routes and scan orchestration
- `iot-scanner/scanner.py` — Network scanning, vendor lookup, CVE queries, recommendations
- `iot-scanner/templates/index.html` — Bootstrap-based UI
- `iot-scanner/static/css/style.css` — Custom dark theme styles
- `iot-scanner/static/js/main.js` — Frontend JS for scan polling and result rendering

### Features
- Network device discovery via nmap ping scan
- Port scanning (top 100 ports with service detection)
- CVE vulnerability lookup from NVD by vendor keyword
- Security recommendations per device
- Downloadable Markdown report
- Real-time progress polling via `/status` endpoint

### Running
- Workflow: `Start application` → `cd iot-scanner && PORT=5000 python app.py`
- Port: 5000

## Key Commands

- `pnpm run typecheck` — full typecheck across all packages
- `pnpm run build` — typecheck + build all packages
- `pnpm --filter @workspace/api-spec run codegen` — regenerate API hooks and Zod schemas from OpenAPI spec
- `pnpm --filter @workspace/db run push` — push DB schema changes (dev only)
- `pnpm --filter @workspace/api-server run dev` — run API server locally

See the `pnpm-workspace` skill for workspace structure, TypeScript setup, and package details.
