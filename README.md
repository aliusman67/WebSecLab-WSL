# OWASP Top 10:2025 Lab

A lightweight, intentionally vulnerable Flask application for learning the OWASP Top 10:2025 on a local or isolated network. Each module pairs a deterministic vulnerable simulation with secure behavior, difficulty-specific investigations, synthetic breach evidence, hints, code comparisons, and a remediation guide.

> [!WARNING]
> This project is intentionally vulnerable. Never expose it to the public internet or use the examples against systems without explicit authorization.

## Quick start (recommended: isolated virtual environment)

```bash
./scripts/setup-venv.sh
./scripts/test-lab.sh
./scripts/run-lab.sh
```

Open <http://127.0.0.1:5000> and sign in with the default learner account:

```text
Username: student
Password: student123
```

The setup script creates `.venv`, installs the fully pinned runtime dependency set, and runs `pip check`. The run and test scripts always invoke the interpreter inside that virtual environment, so globally installed Python packages are not used.

The learner starts with 0/10 completed modules and can access every lab, hint, solution, vulnerable/secure comparison, and progress action.

For administration demos, use:

```text
Username: admin
Password: password
```

Activation is optional, but is useful for local development:

```bash
source .venv/bin/activate
python -m unittest discover -s tests -v
python -m flask --app run run --host 127.0.0.1 --port 5000
```

Debug mode is deliberately off by default. If it is needed for development, enable it only on the loopback interface with `FLASK_DEBUG=1`.

## Difficulty model

Each OWASP module has three distinct scenarios, inputs, and response fixtures:

| Level | Experience |
| --- | --- |
| Low / Guided | Shows a known-good request and an obvious boundary request. Best for learning the vulnerability signal. |
| Medium / Analyst | Uses production-like paths, nested documents, account references, and fewer clues. |
| High / Independent | Shows only a baseline request. The learner derives the boundary condition from the scenario and hints. |

Submitted values are evaluated by the selected module and difficulty—not by a shared keyword check. Successful vulnerable requests return realistic HTTP artifacts containing clearly marked `SYNTHETIC-LAB` records such as invoices, internal configuration, build metadata, account state, audit events, or stack traces. Secure mode processes the same input but returns a constrained or rejected response. The coupon lab also preserves local scenario state so replay and idempotency failures can be observed; use **Reset state** to start it again.

## Lab safety boundaries

- Learner input is never executed as Python, SQL, shell, template, or deserialization code.
- The simulator performs no outbound request and uses only in-memory deterministic fixtures.
- Every displayed identity, credential, host, transaction, and token is synthetic lab data.
- Inputs are limited to 2,000 characters and the local runner binds to `127.0.0.1` by default.
- Runtime and transitive Python dependencies are pinned in `requirements.txt` and isolated in `.venv`.

## Docker (optional)

```bash
docker compose up --build
```

The image installs dependencies into `/opt/venv`, runs as an unprivileged user, uses a read-only root filesystem, drops Linux capabilities, and publishes the lab only on `127.0.0.1:5000`.

## Frontend

- Jinja2 component templates
- HTMX for tabs, forms, hints, filters, mode changes, and lab reset
- Tailwind CSS and DaisyUI from CDN (no Node or build step)
- Alpine.js for the sidebar, dropdowns, modal, password reveal, and theme
- Lucide icons
- Custom responsive design system in `app/static/css/app.css`

## Screenshots

Screenshot placeholders are tracked in [`docs/screenshots/README.md`](docs/screenshots/README.md).

| Page | Placeholder |
| --- | --- |
| Landing page | `docs/screenshots/landing.png` |
| Login page | `docs/screenshots/login.png` |
| Dashboard | `docs/screenshots/dashboard.png` |
| Module detail | `docs/screenshots/module-detail.png` |
| Admin console | `docs/screenshots/admin.png` |

## Useful routes

- `/dashboard` — learning overview and module grid
- `/modules/a01` through `/modules/a10` — interactive module pages
- `/admin` — local user, event, configuration, and reset demos
- `/lab/debug-demo` — intentionally verbose debug error
- `/lab/secure-error` — secure generic error comparison
- `/health` — container health response

The lab scenarios are deterministic simulations. They do not execute submitted input as code or send traffic to external targets.
