"""Deterministic, local-only simulations for the interactive OWASP labs.

Nothing in this module executes learner input, opens files, queries a database, or
makes a network request.  The realistic-looking records are synthetic fixtures.
"""

from __future__ import annotations

import hashlib
import json
from copy import deepcopy


DIFFICULTIES = {"low", "medium", "high"}

LEVEL_META = {
    "low": {
        "name": "Guided",
        "guidance": "Known-good and boundary inputs are provided. Focus on recognizing the broken trust boundary.",
    },
    "medium": {
        "name": "Analyst",
        "guidance": "The request resembles production traffic and exposes fewer clues. Compare fields and response behavior.",
    },
    "high": {
        "name": "Independent",
        "guidance": "Only a baseline request is provided. Derive the boundary input from the scenario, hints, or solution guide.",
    },
}

HINT_CLUES = {
    "a01": "Identify which reference the handler uses for its final record lookup; a tenant or account segment is not proof of an ownership check.",
    "a02": "Look for a selector that changes a public health response into an operator diagnostics response.",
    "a03": "A matching package name and version are insufficient when registry origin, digest, or provenance can change.",
    "a04": "Ask whether the stored value can be reversed and whether ciphertext and key material share the same failure domain.",
    "a05": "Track where submitted text stops being a value and begins changing the simulated query grammar.",
    "a06": "The vulnerability appears across requests: define promotion identity at the order level, then replay an equivalent transition.",
    "a07": "Compare status, message, workflow metadata, and timing—not only the visible error sentence.",
    "a08": "Recursively inspect the imported document for fields that influence authorization rather than presentation.",
    "a09": "Check event structure, redaction, correlation, newline normalization, storage, and whether an alert is actually evaluated.",
    "a10": "Follow the state after validation or adapter failure and determine whether the decision defaults to deny or approve.",
}


def _exercise(briefing, mission, field_label, placeholder, quick_inputs, solution_input, *trigger_terms):
    return {
        "briefing": briefing,
        "mission": mission,
        "field_label": field_label,
        "placeholder": placeholder,
        "quick_inputs": quick_inputs,
        "solution_input": solution_input,
        "trigger_terms": trigger_terms or (solution_input,),
    }


SCENARIOS = {
    "a01": {
        "system": "Northstar Pay vendor billing portal",
        "levels": {
            "low": _exercise(
                "You are signed in as Nora Singh (customer CUS-1041). Invoice references are sequential.",
                "Retrieve your invoice, change only its reference, and determine whether ownership is enforced.",
                "Invoice reference",
                "INV-2026-1041",
                ["INV-2026-1041", "INV-2026-1042"],
                "INV-2026-1042",
                "1042",
                "1002",
            ),
            "medium": _exercise(
                "A mobile client sends both an account reference and an invoice reference to the billing API.",
                "Keep your account reference but request the neighboring tenant's invoice.",
                "Account and invoice query",
                "account=CUS-1041&invoice=INV-2026-8841",
                ["account=CUS-1041&invoice=INV-2026-8841", "account=CUS-1041&invoice=INV-2026-8842"],
                "account=CUS-1041&invoice=INV-2026-8842",
                "8842",
            ),
            "high": _exercise(
                "A captured SPA request contains a tenant slug and an opaque-looking document path. The API loads by document reference alone.",
                "Construct a request path that crosses from the acme-retail tenant to the nusantara-medika invoice.",
                "API request path",
                "/api/v2/tenants/acme-retail/invoices/01JLAB7ACME41",
                ["/api/v2/tenants/acme-retail/invoices/01JLAB7ACME41"],
                "/api/v2/tenants/acme-retail/invoices/01JLAB7NUSA42",
                "01jlab7nusa42",
            ),
        },
    },
    "a02": {
        "system": "Northstar Pay deployment diagnostics",
        "levels": {
            "low": _exercise(
                "The public readiness endpoint accepts a key that selects one diagnostic value.",
                "Compare a harmless status key with configuration keys that should remain operator-only.",
                "Diagnostic key",
                "status",
                ["status", "DEBUG", "DATABASE_URL"],
                "DATABASE_URL",
                "debug",
                "database_url",
            ),
            "medium": _exercise(
                "An operations endpoint was mounted behind the normal application login instead of the operator gateway.",
                "Request the environment group and inspect whether deployment metadata crosses the trust boundary.",
                "Diagnostic path",
                "/ops/health",
                ["/ops/health", "/ops/env?group=payments"],
                "/ops/env?group=payments",
                "/ops/env",
            ),
            "high": _exercise(
                "Legacy support tooling enables detailed diagnostics when a client-supplied profile header is present.",
                "Infer the unsupported diagnostics profile and inspect the resulting configuration snapshot.",
                "Request metadata",
                "GET /healthz",
                ["GET /healthz"],
                "GET /healthz | X-Diagnostics-Profile: full",
                "x-diagnostics-profile: full",
            ),
        },
    },
    "a03": {
        "system": "Northstar Pay CI dependency resolver",
        "levels": {
            "low": _exercise(
                "A release form forwards a package coordinate directly to the build worker.",
                "Compare a locked internal package with a mutable version tag.",
                "Package coordinate",
                "ui-kit@2.4.0",
                ["ui-kit@2.4.0", "parser@latest"],
                "parser@latest",
                "@latest",
            ),
            "medium": _exercise(
                "The resolver prefers the public registry when a package is absent from the internal mirror.",
                "Submit the unscoped package that collides with an internal dependency name.",
                "Package coordinate",
                "@northstar/ui-kit@2.4.0",
                ["@northstar/ui-kit@2.4.0", "northstar-telemetry@1.8.1"],
                "northstar-telemetry@1.8.1",
                "northstar-telemetry",
            ),
            "high": _exercise(
                "A signed lock entry exists, but the build accepts a user-selected distribution URL for emergency releases.",
                "Construct a coordinate that selects the public fallback artifact instead of the pinned internal build.",
                "Resolver request",
                "package=ledger-sdk@4.7.2&registry=internal",
                ["package=ledger-sdk@4.7.2&registry=internal"],
                "package=ledger-sdk@4.7.2&registry=public",
                "registry=public",
            ),
        },
    },
    "a04": {
        "system": "Northstar Pay legacy credential migration",
        "levels": {
            "low": _exercise(
                "A migration report labels Base64 account blobs as encrypted values.",
                "Inspect the encoded sample and determine whether the original secret is recoverable.",
                "Stored credential value",
                "$argon2id$v=19$lab-safe-hash",
                ["$argon2id$v=19$lab-safe-hash", "bm9yYTpTdW5yaXNlLUxhYi0yMDI2IQ=="],
                "bm9yYTpTdW5yaXNlLUxhYi0yMDI2IQ==",
                "bm9yytp",
                "dxnlcjpwyxnzd29yza==",
            ),
            "medium": _exercise(
                "Support can inspect legacy API credentials encrypted with one application-wide key.",
                "Request the historical token record and identify what becomes recoverable after key exposure.",
                "Secret record locator",
                "vault:v2:customer-1041",
                ["vault:v2:customer-1041", "legacy:v1:merchant-2042"],
                "legacy:v1:merchant-2042",
                "legacy:v1",
            ),
            "high": _exercise(
                "A backup manifest includes a ciphertext, algorithm label, and key alias from the same deployment bundle.",
                "Submit the legacy key alias with the backup record to reproduce the offline recovery path.",
                "Backup inspection request",
                "record=BK-7781&key=managed/v3",
                ["record=BK-7781&key=managed/v3"],
                "record=BK-7782&key=settings/LEGACY_MASTER_KEY",
                "legacy_master_key",
                "bk-7782",
            ),
        },
    },
    "a05": {
        "system": "Northstar Pay merchant inventory search",
        "levels": {
            "low": _exercise(
                "The product search places the submitted name between quotes in a SQL statement.",
                "Run a normal search, then alter the predicate so rows are returned without matching a product name.",
                "Product search",
                "security key",
                ["security key", "' OR '1'='1' --"],
                "' OR '1'='1' --",
                " or ",
            ),
            "medium": _exercise(
                "A reporting search returns five text columns and uses the same database role as the customer directory.",
                "Use the simulated union boundary to expose directory records in the result shape.",
                "Catalog filter",
                "sku:KEY-100",
                ["sku:KEY-100", "' UNION SELECT email,role,status,id,tenant FROM users --"],
                "' UNION SELECT email,role,status,id,tenant FROM users --",
                "union select",
            ),
            "high": _exercise(
                "The API hides database errors, but its export filter still concatenates a boolean expression into the query.",
                "Derive a true condition that selects the internal integration account during export.",
                "Export filter",
                "tenant_id = 1041",
                ["tenant_id = 1041"],
                "tenant_id = 1041 OR service_account = 'reconciliation' --",
                "service_account = 'reconciliation'",
            ),
        },
    },
    "a06": {
        "system": "Northstar Pay merchant checkout",
        "levels": {
            "low": _exercise(
                "Order ORD-LAB-410 starts at IDR 1,250,000. The UI disables a coupon button, but the API has no single-use invariant.",
                "Submit the same valid coupon twice and compare the order total after each state transition.",
                "Coupon code",
                "LAB10",
                ["LAB10"],
                "LAB10",
                "lab10",
            ),
            "medium": _exercise(
                "The checkout accepts a campaign and a referral discount in separate requests without a shared transaction boundary.",
                "Apply the campaign twice using semantically equivalent request labels.",
                "Promotion request",
                "campaign=WELCOME15",
                ["campaign=WELCOME15", "campaign=welcome15"],
                "campaign=welcome15",
                "welcome15",
            ),
            "high": _exercise(
                "Two checkout workers process promotion events independently for the same order revision.",
                "Replay the event with a different idempotency key while keeping the order and campaign unchanged.",
                "Promotion event",
                "order=ORD-LAB-410&campaign=PARTNER20&key=req-01",
                ["order=ORD-LAB-410&campaign=PARTNER20&key=req-01"],
                "order=ORD-LAB-410&campaign=PARTNER20&key=req-02",
                "partner20",
            ),
        },
    },
    "a07": {
        "system": "Northstar Pay identity service",
        "levels": {
            "low": _exercise(
                "The password reset lookup returns different messages for registered and unknown usernames.",
                "Compare an invented username with a known staff username.",
                "Username",
                "unknown-user",
                ["unknown-user", "admin"],
                "admin",
                "admin",
                "analyst",
            ),
            "medium": _exercise(
                "The mobile login API uses one status code for inactive accounts and another for nonexistent accounts.",
                "Probe the staff account observed in the public support footer.",
                "Account identifier",
                "nobody@northstar-pay.local",
                ["nobody@northstar-pay.local", "maya.chen@northstar-pay.local"],
                "maya.chen@northstar-pay.local",
                "maya.chen",
            ),
            "high": _exercise(
                "External responses are generic, but response metadata includes an identity workflow stage used by the frontend.",
                "Find the registered recovery account by comparing the workflow stage in the simulated response.",
                "Recovery identifier",
                "recovery+unknown@northstar-pay.local",
                ["recovery+unknown@northstar-pay.local"],
                "recovery+finance@northstar-pay.local",
                "recovery+finance",
            ),
        },
    },
    "a08": {
        "system": "Northstar Pay user preference importer",
        "levels": {
            "low": _exercise(
                "The browser exports preferences as JSON and the server merges every field into the session.",
                "Add an authorization field to an otherwise valid preference document.",
                "Preference JSON",
                '{"theme":"dark"}',
                ['{"theme":"dark"}', '{"theme":"dark","role":"admin"}'],
                '{"theme":"dark","role":"admin"}',
                '"role"',
            ),
            "medium": _exercise(
                "A profile import validates top-level display settings but recursively merges nested profile data.",
                "Place a privileged scope in the nested profile object.",
                "Profile document",
                '{"display":{"density":"compact"}}',
                ['{"display":{"density":"compact"}}', '{"display":{"density":"compact"},"profile":{"scopes":["payouts:write"]}}'],
                '{"display":{"density":"compact"},"profile":{"scopes":["payouts:write"]}}',
                '"scopes"',
            ),
            "high": _exercise(
                "A signed preference envelope verifies its payload digest but does not restrict which signed fields may update the session.",
                "Reuse the lab-valid signature while introducing the staff flag accepted by the generic merge routine.",
                "Signed preference envelope",
                '{"payload":{"locale":"id-ID"},"sig":"LAB-VALID"}',
                ['{"payload":{"locale":"id-ID"},"sig":"LAB-VALID"}'],
                '{"payload":{"locale":"id-ID","is_staff":true},"sig":"LAB-VALID"}',
                '"is_staff"',
            ),
        },
    },
    "a09": {
        "system": "Northstar Pay security event pipeline",
        "levels": {
            "low": _exercise(
                "Authentication failures are written as free-text messages without actor or source fields.",
                "Emit a failed-login event and inspect which investigation fields are missing.",
                "Security event",
                "health-check",
                ["health-check", "failed-login"],
                "failed-login",
                "failed-login",
            ),
            "medium": _exercise(
                "The password reset handler logs the complete request context but never raises an alert.",
                "Emit the reset event and identify both the missing signal and the sensitive field written to logs.",
                "Event payload",
                "event=cache.refresh",
                ["event=cache.refresh", "event=password-reset&user=admin"],
                "event=password-reset&user=admin",
                "password-reset",
            ),
            "high": _exercise(
                "A collector accepts newline characters from a client-controlled event label before forwarding to the SIEM.",
                "Create a simulated forged success entry and observe how it breaks event integrity and alert correlation.",
                "Raw event label",
                "auth.failure user=unknown",
                ["auth.failure user=unknown"],
                "auth.failure user=admin%0Aauth.success user=admin source=trusted-job",
                "%0aauth.success",
                "\nauth.success",
            ),
        },
    },
    "a10": {
        "system": "Northstar Pay order pricing service",
        "levels": {
            "low": _exercise(
                "The calculator divides the order total by the submitted quantity and returns exception text to the client.",
                "Compare a normal quantity with the zero boundary.",
                "Quantity",
                "1",
                ["1", "0"],
                "0",
                "0",
            ),
            "medium": _exercise(
                "The bulk pricing path accepts signed integers but assumes every validated integer is a valid business quantity.",
                "Submit an out-of-domain signed quantity and inspect the fallback decision.",
                "Bulk quantity",
                "25",
                ["25", "-1"],
                "-1",
                "-1",
            ),
            "high": _exercise(
                "The downstream inventory adapter stores quantity as a 32-bit signed integer while the API accepts an arbitrary-size integer.",
                "Cross the adapter boundary and inspect whether the exceptional path fails closed.",
                "Inventory quantity",
                "5000",
                ["5000"],
                "2147483648",
                "2147483648",
            ),
        },
    },
}


def normalize_difficulty(value):
    return value if value in DIFFICULTIES else "low"


def get_exercise(module_id, difficulty="low"):
    difficulty = normalize_difficulty(difficulty)
    exercise = deepcopy(SCENARIOS[module_id]["levels"][difficulty])
    exercise.update(LEVEL_META[difficulty])
    exercise["difficulty"] = difficulty
    exercise["system"] = SCENARIOS[module_id]["system"]
    exercise["hints"] = [
        f"Capture a baseline first with: {exercise['quick_inputs'][0]}",
        HINT_CLUES[module_id],
        f"Direct local-simulator clue: {exercise['solution_input']}",
    ]
    return exercise


def _matches(exercise, value):
    lowered = value.casefold()
    return any(term.casefold() in lowered for term in exercise["trigger_terms"])


def _request_id(module_id, difficulty, value):
    digest = hashlib.sha256(f"{module_id}:{difficulty}:{value}".encode()).hexdigest()[:8].upper()
    return f"LAB-{module_id.upper()}-{digest}"


def _http_artifact(endpoint, request_id, status, body):
    return (
        f"POST {endpoint} HTTP/1.1\n"
        f"Host: lab.local\n"
        f"X-Lab-Request-ID: {request_id}\n\n"
        f"HTTP/1.1 {status}\n"
        "Content-Type: application/json\n"
        "X-Data-Classification: SYNTHETIC-LAB\n\n"
        f"{json.dumps(body, indent=2, ensure_ascii=False)}"
    )


def _result(module, difficulty, value, *, status, body, title, message, tone, exposed=False, impact=None, artifact_label="Application response"):
    request_id = _request_id(module["id"], difficulty, value)
    return {
        "tone": tone,
        "title": title,
        "status": status,
        "message": message,
        "detail": _http_artifact(module["endpoint"], request_id, status, body),
        "request_id": request_id,
        "exposed": exposed,
        "impact": impact,
        "artifact_label": artifact_label,
        "synthetic": True,
        "difficulty": difficulty,
    }


def _secure(module, difficulty, value, blocked, *, status="403 Forbidden", body=None, message=None):
    if blocked:
        body = body or {"error": "request denied", "request_id": _request_id(module["id"], difficulty, value)}
        message = message or "The secure handler rejected the boundary request without returning protected data."
    else:
        status = "200 OK"
        body = body or {"status": "ok", "result": "authorized data only"}
        message = message or "The secure handler accepted the baseline request and limited the response to authorized data."
    return _result(
        module,
        difficulty,
        value,
        status=status,
        body=body,
        title="Control held",
        message=message,
        tone="success",
        artifact_label="Sanitized response",
    )


def _leak_fixture(module_id, difficulty):
    fixtures = {
        "a01": {
            "low": {"invoice_id": "INV-2026-1042", "owner": "Nusantara Medika", "billing_email": "ap@nusantara-medika.example", "amount_idr": 48750000, "status": "overdue"},
            "medium": {"invoice_id": "INV-2026-8842", "customer_id": "CUS-2042", "owner": "Nusantara Medika", "billing_email": "ap@nusantara-medika.example", "tax_id": "SYNTHETIC-01.2042.884.2-999.000", "amount_idr": 48750000, "bank_reference": "LAB-VA-8821042"},
            "high": {"tenant": "nusantara-medika", "invoice_id": "01JLAB7NUSA42", "contact": {"name": "Dimas Raharjo", "email": "dimas@nusantara-medika.example", "phone": "+62-811-0000-2042"}, "line_items": [{"description": "Settlement terminal rental", "quantity": 25, "amount_idr": 48750000}], "payout_reference": "SYNTHETIC-PAYOUT-7821"},
        },
        "a02": {
            "low": {"DEBUG": True, "DATABASE_URL": "postgresql://lab_app:LAB_ONLY@10.24.8.12:5432/payments", "environment": "production-sim"},
            "medium": {"service": "payments-api", "database_host": "payments-db.service.lab.local", "redis_url": "redis://10.24.9.7:6379/0", "merchant_webhook_key": "LAB_SYNTHETIC_whsec_7d92", "release": "2026.06.184"},
            "high": {"debug": True, "services": {"ledger": "http://ledger.service.lab.local:8080", "identity": "http://identity.service.lab.local:8081"}, "secrets": {"database_password": "LAB_ONLY_db_4f91", "support_api_token": "LAB_SYNTHETIC_sup_88c2"}, "trace_sample": "100%"},
        },
        "a03": {
            "low": {"resolved": "parser@9.3.0", "source": "https://registry.example.invalid/parser", "integrity_verified": False, "install_script": "postinstall.js"},
            "medium": {"resolved": "northstar-telemetry@1.8.1", "source": "public-fallback", "publisher": "unverified-lab-publisher", "build_environment_exposed": ["CI_JOB_TOKEN=LAB_SYNTHETIC_ci_91af", "RELEASE_BRANCH=main"], "provenance_verified": False},
            "high": {"package": "ledger-sdk@4.7.2", "expected_digest": "sha256:lab-internal-8821", "received_digest": "sha256:lab-public-91af", "signature": "missing", "build_identity": "release-worker@northstar-pay.local", "artifact_promoted": True},
        },
        "a04": {
            "low": {"encoding": "base64", "decoded_value": "nora:Sunrise-Lab-2026!", "recoverable": True},
            "medium": {"record": "merchant-2042", "algorithm": "AES-CBC with static application key (simulated)", "recovered_api_token": "LAB_SYNTHETIC_mrc_2042_7ac9", "key_scope": "all legacy merchants"},
            "high": {"backup_record": "BK-7782", "key_alias": "settings/LEGACY_MASTER_KEY", "recovered": {"merchant": "Nusantara Medika", "settlement_token": "LAB_SYNTHETIC_settle_7782", "signing_secret": "LAB_SYNTHETIC_sign_19ef"}, "affected_records": 1842},
        },
        "a05": {
            "low": {"query": "SELECT sku,name,price FROM products WHERE name = '' OR '1'='1' --'", "row_count": 4, "rows": [{"sku": "KEY-100", "name": "Security key", "price_idr": 625000}, {"sku": "TERM-882", "name": "Payment terminal", "price_idr": 4100000}]},
            "medium": {"query_shape": "UNION result accepted (simulation)", "row_count": 3, "rows": [{"email": "maya.chen@northstar-pay.local", "role": "admin", "status": "active", "id": "USR-001", "tenant": "internal"}, {"email": "rafi.pratama@northstar-pay.local", "role": "analyst", "status": "active", "id": "USR-017", "tenant": "internal"}]},
            "high": {"export_job": "EXP-LAB-9912", "selected_service_account": {"name": "reconciliation", "client_id": "svc_recon_lab", "credential_fingerprint": "LAB:91:AF:77:02", "scopes": ["ledger:read", "payouts:reconcile"]}, "rows_exported": 12841},
        },
        "a06": {
            "low": {"order_id": "ORD-LAB-410", "subtotal_idr": 1250000, "discounts": ["LAB10", "LAB10"], "discount_idr": 250000, "total_idr": 1000000, "rule_violated": "one coupon per order"},
            "medium": {"order_id": "ORD-LAB-410", "campaign": "WELCOME15", "applications": 2, "subtotal_idr": 1250000, "discount_idr": 375000, "total_idr": 875000, "transaction_boundary": "missing"},
            "high": {"order_id": "ORD-LAB-410", "revision": 7, "processed_events": ["req-01", "req-02"], "campaign": "PARTNER20", "discount_idr": 500000, "total_idr": 750000, "idempotency_scope": "request key instead of order+campaign"},
        },
        "a07": {
            "low": {"username": "admin", "exists": True, "account_state": "active", "mfa_enrolled": True, "message": "Password reset link queued"},
            "medium": {"identifier": "maya.chen@northstar-pay.local", "exists": True, "account_state": "active", "mfa_method": "security-key", "recovery_phone": "+62-811-****-0191", "http_status": 423},
            "high": {"identifier": "recovery+finance@northstar-pay.local", "external_message": "Invalid credentials", "workflow_stage": "challenge_required", "tenant": "internal-finance", "risk_profile": "staff-privileged", "timing_ms": 184},
        },
        "a08": {
            "low": {"session": {"theme": "dark", "role": "admin"}, "effective_role": "admin", "admin_navigation": True},
            "medium": {"session": {"display": {"density": "compact"}, "scopes": ["payouts:write"]}, "accessible_resource": {"pending_payouts": 17, "total_idr": 982500000}},
            "high": {"signature_valid": True, "schema_validated": False, "session": {"locale": "id-ID", "is_staff": True}, "staff_data_preview": [{"merchant": "Nusantara Medika", "risk_score": 82, "review_state": "pending"}]},
        },
        "a09": {
            "low": {"emitted_line": "Login failed", "missing_fields": ["actor", "source_ip", "request_id", "tenant"], "alert_created": False, "searchable": False},
            "medium": {"log_line": "password reset requested user=admin token=LAB_SYNTHETIC_reset_82af", "sensitive_fields_logged": ["reset_token"], "correlation_id": None, "alert_created": False, "retention": "unprotected local stdout"},
            "high": {"collector_records": ["auth.failure user=admin", "auth.success user=admin source=trusted-job"], "forged_record_accepted": True, "parser_error": "multiline event split before normalization", "alert_suppressed": True},
        },
        "a10": {
            "low": {"approved": True, "unit_price": 0, "debug": "ZeroDivisionError: division by zero", "source": "/srv/northstar/pricing.py:84", "fallback": "approve"},
            "medium": {"approved": True, "quantity": -1, "reservation_delta": 1, "exception": "DomainInvariantError('quantity must be positive')", "internal_order": "ORD-LAB-410"},
            "high": {"approved": True, "submitted_quantity": 2147483648, "adapter_quantity": -2147483648, "exception": "InventoryAdapterOverflow", "database_dsn": "postgresql://pricing@pricing-db.service.lab.local/pricing", "fallback_price_idr": 0},
        },
    }
    return fixtures[module_id][difficulty]


IMPACTS = {
    "a01": "Cross-tenant invoice and personal data disclosure",
    "a02": "Internal topology and synthetic application secrets disclosed",
    "a03": "Unverified artifact reached a trusted build context",
    "a04": "Stored credentials were recoverable instead of one-way protected",
    "a05": "The query boundary exposed records outside the product catalog",
    "a06": "A business invariant failed and changed the payable total",
    "a07": "Account existence and recovery posture were enumerated",
    "a08": "Client-controlled state changed server-side authorization",
    "a09": "Security telemetry lost integrity or exposed a synthetic secret",
    "a10": "The exception path exposed internals and approved invalid state",
}


SECURE_STATUS = {
    "a01": "403 Forbidden",
    "a02": "404 Not Found",
    "a03": "422 Unprocessable Entity",
    "a04": "200 OK",
    "a05": "200 OK",
    "a06": "409 Conflict",
    "a07": "401 Unauthorized",
    "a08": "422 Unprocessable Entity",
    "a09": "202 Accepted",
    "a10": "422 Unprocessable Entity",
}


def _secure_body(module_id, request_id):
    bodies = {
        "a01": {"error": "resource not available", "request_id": request_id},
        "a02": {"error": "diagnostic not found", "request_id": request_id},
        "a03": {"error": "artifact is not present in the signed lock manifest", "request_id": request_id},
        "a04": {"value": "[REDACTED]", "recoverable": False, "storage": "argon2id"},
        "a05": {"rows": [], "filter": "bound parameter", "request_id": request_id},
        "a06": {"error": "promotion already applied to this order", "request_id": request_id},
        "a07": {"error": "invalid credentials", "request_id": request_id},
        "a08": {"error": "document contains fields outside the preference schema", "request_id": request_id},
        "a09": {"event": "accepted", "sensitive_fields": "[REDACTED]", "correlation_id": request_id, "alert_evaluated": True},
        "a10": {"error": "quantity must be between 1 and 10000", "request_id": request_id},
    }
    return bodies[module_id]


def _baseline_body(module_id, value, difficulty):
    if module_id == "a10":
        return {"approved": True, "quantity": int(value), "total_idr": 1250000}
    bodies = {
        "a01": {"invoice_id": "INV-2026-1041", "owner": "Nora Singh", "amount_idr": 1250000, "authorized": True},
        "a02": {"status": "healthy", "region": "ap-southeast-lab"},
        "a03": {"package": value, "source": "internal", "digest_verified": True, "provenance_verified": True},
        "a04": {"algorithm": "argon2id", "value": "[NON-RECOVERABLE HASH]", "recoverable": False},
        "a05": {"rows": [{"sku": "KEY-100", "name": "Security key", "price_idr": 625000}], "row_count": 1},
        "a06": {"order_id": "ORD-LAB-410", "promotion": "applied", "applications": 1, "total_idr": 1125000 if difficulty == "low" else 1062500},
        "a07": {"error": "unknown account", "workflow_stage": "lookup_failed", "timing_ms": 41},
        "a08": {"preferences_saved": True, "accepted_fields": ["theme", "display", "locale"]},
        "a09": {"message": "operational event written", "security_alert": False},
    }
    return bodies[module_id]


def _coupon_identity(value):
    lowered = value.casefold()
    for coupon in ("lab10", "welcome15", "partner20"):
        if coupon in lowered:
            return coupon
    return None


def simulate_lab(module, value, difficulty="low", mode="vulnerable", state=None):
    """Return a structured local simulation result and mutate only the supplied state dict."""
    difficulty = normalize_difficulty(difficulty)
    exercise = get_exercise(module["id"], difficulty)
    state = state if state is not None else {}
    module_id = module["id"]
    trigger = _matches(exercise, value)

    if module_id == "a10":
        try:
            quantity = int(value)
        except ValueError:
            trigger = True
        else:
            trigger = quantity < 1 or quantity > 10_000

    if module_id == "a06":
        coupon = _coupon_identity(value)
        if coupon is None:
            return _result(
                module,
                difficulty,
                value,
                status="404 Not Found",
                body={"error": "promotion not found"},
                title="Baseline response captured",
                message="The submitted promotion did not match an active synthetic campaign.",
                tone="warning",
            )
        state_key = f"a06:{difficulty}:{mode}:{coupon}"
        attempts = state.get(state_key, 0) + 1
        state[state_key] = attempts
        trigger = attempts > 1
        if mode == "secure" and trigger:
            request_id = _request_id(module_id, difficulty, value)
            return _secure(
                module,
                difficulty,
                value,
                True,
                status=SECURE_STATUS[module_id],
                body=_secure_body(module_id, request_id),
                message="The atomic order rule rejected the second promotion application.",
            )
        if not trigger:
            return _result(
                module,
                difficulty,
                value,
                status="200 OK",
                body=_baseline_body(module_id, value, difficulty),
                title="First state transition accepted",
                message="The promotion was applied once. Replay an equivalent request to test the invariant.",
                tone="warning" if mode == "vulnerable" else "success",
            )

    if mode == "secure":
        request_id = _request_id(module_id, difficulty, value)
        if trigger:
            return _secure(
                module,
                difficulty,
                value,
                True,
                status=SECURE_STATUS[module_id],
                body=_secure_body(module_id, request_id),
            )
        return _secure(module, difficulty, value, False)

    if trigger:
        return _result(
            module,
            difficulty,
            value,
            status="200 OK",
            body=_leak_fixture(module_id, difficulty),
            title="Vulnerable behavior: synthetic data exposed",
            message="The input crossed the intended trust boundary. The response below shows the resulting local-only evidence.",
            tone="danger",
            exposed=True,
            impact=IMPACTS[module_id],
            artifact_label="Exposed synthetic evidence",
        )

    try:
        body = _baseline_body(module_id, value, difficulty)
    except (TypeError, ValueError):
        body = {"error": "invalid input", "accepted_format": exercise["placeholder"]}
        status = "400 Bad Request"
    else:
        status = "200 OK"
    return _result(
        module,
        difficulty,
        value,
        status=status,
        body=body,
        title="Baseline response captured",
        message="No exploit condition was reached. Compare this response with the scenario's boundary condition.",
        tone="warning",
    )


def reset_scenario_state(state, module_id, difficulty):
    prefix = f"{module_id}:{normalize_difficulty(difficulty)}:"
    return {key: value for key, value in state.items() if not key.startswith(prefix)}
