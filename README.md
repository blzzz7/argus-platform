# Argus ITDR v2

AI-assisted Identity Threat Detection & Response for Microsoft Entra ID, with human-approved response actions.

SOC teams need to identify suspicious sign-in patterns and review the impact of containment before acting. Argus groups tenant-scoped telemetry into account alerts, generates AI-assisted investigation material, and records response outcomes. It is intended for SOC analysts, security engineers, and auditors investigating identity incidents.

**Responsible use.** The Red Team sandbox sends real authentication requests to the configured test directory. Use it only with explicit authorization. Keep `ENABLE_REAL_REMEDIATION=false` during development.

[Live demo](https://argusplatform.streamlit.app)

## Screenshots

![Dashboard](docs/images/dashboard.png)
![Threat Response & AI Center](docs/images/threat-response-center.png)
![Response preview](docs/images/response-preview.png)
![Red Team controller](docs/images/red-team-controller.png)

## Key features

- Tenant-scoped dashboards, audit reports, and role-based access with Supabase Auth and TOTP MFA.
- Detection over normalized telemetry. Recorded Entra authentication failures in the sandbox use Windows-style `EventID=4625`; recorded successes use `4624`. The app also accepts CSV telemetry in its event schema.
- Account alert review, AI-generated action proposals, and Sigma YAML validated with pySigma.
- Admin-controlled response previews, live account actions, and tenant-scoped audit history.

## Architecture

```mermaid
flowchart LR
    S["Streamlit sandbox"] -->|Test authentication| E["Microsoft Entra ID"]
    E -->|Authentication outcome| S
    S -->|Normalized events| D["Supabase"]
    S -->|Telemetry| B["Flask bridge"]
    B -->|NDJSON logs| W["Wazuh"]
    W -->|Indexed audit results| B
    B -->|Audit reads| U["Streamlit workspace"]
    D -->|Tenant data via RLS| U
    U -->|Admin-approved live response| G["Microsoft Graph"]
```

- **Streamlit** hosts the investigation workspace and authorized Admin sandbox.
- **Supabase** stores events, audit records and connector settings, with user-scoped access through row-level security (RLS).
- **Flask bridge** binds credentials to a tenant, writes ingest logs and proxies Wazuh audit reads.
- **SIEM adapters** support Wazuh, Splunk HEC and Microsoft Sentinel.
- **AI providers** support investigation and Sigma generation through Groq/OpenAI-compatible services, with Ollama available for the generator when its Python client is installed.
- **Microsoft Graph** applies enabled live identity responses.

## Quick start

This example uses Python 3.12. The repository leaves Python and dependency versions unpinned. Set the hash placeholder to the 64-character SHA-256 hex digest of a password you choose, then sign in as `local-admin`. These commands assume a clean checkout without a `.env` override. The UI runs in simulation without connector credentials. Persistent data and audit writes require a Supabase client and schema.

**Windows PowerShell**

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
$env:ARGUS_ADMIN_USER = 'local-admin'
$env:ARGUS_ADMIN_HASH = '<sha256-password-hex>'
$env:ENABLE_REAL_REMEDIATION = 'false'
streamlit run app_ui.py --theme.base=dark
```

**Linux/macOS**

```bash
python3.12 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
export ARGUS_ADMIN_USER='local-admin'
export ARGUS_ADMIN_HASH='<sha256-password-hex>'
export ENABLE_REAL_REMEDIATION=false
streamlit run app_ui.py --theme.base=dark
```

## Configuration

An **application tenant UUID** identifies an Argus workspace. `ARGUS_TENANT_ID` and the connector field `entra_tenant_id` identify an **Entra directory**. Set the local workspace UUID explicitly when using an Entra directory ID. Never commit `.env`, credentials, or telemetry.

| Name | Required? | Purpose | Example |
|---|---|---|---|
| `SUPABASE_URL` | For hosted sign-in or persistence | Supabase project URL | `https://project.example.test` |
| `SUPABASE_ANON_KEY` | For Supabase Auth | Publishable/anon key used with the user JWT for RLS | `<publishable-key>` |
| `SUPABASE_KEY` | For local Admin persistence | Server-side local Admin key. Never expose it. | `<service-role-key>` |
| `ARGUS_ADMIN_USER` | With the recommended local login pair | Local Admin username | `local-admin` |
| `ARGUS_ADMIN_HASH` | With the recommended local login pair | SHA-256 password hex digest | `<sha256-password-hex>` |
| `ADMIN_USER` | With the plaintext local login pair | Local development only. Overrides `ARGUS_ADMIN_USER`. | `local-admin` |
| `ADMIN_PASS` | With the plaintext local login pair | Local development only. Plaintext supported. Prefer `ARGUS_ADMIN_USER` and `ARGUS_ADMIN_HASH`. | `<local-password>` |
| `ARGUS_LOCAL_TENANT_ID` | Recommended for local Admin with Entra configured | Application workspace UUID. Falls back to `ARGUS_TENANT_ID` or the built-in workspace. | `<workspace-uuid>` |
| `AUTH_REQUIRE_MFA` | No | Hosted TOTP MFA enforcement, on by default | `true` |
| `AUTH_MAX_SESSION_SECONDS` | No | Session age limit, defaults to 28800 seconds | `28800` |
| `ARGUS_TENANT_ID` | For sandbox Entra authentication | Entra directory UUID | `<directory-uuid>` |
| `ARGUS_CLIENT_ID` | For sandbox Entra authentication | Entra application registration ID | `<client-uuid>` |
| `ARGUS_CLIENT_SECRET` | For confidential-client Graph access | Entra app client secret | `<client-secret>` |
| `ARGUS_DOMAIN` | When needed for sandbox identity resolution | Entra sign-in domain | `example.test` |
| `ARGUS_SANDBOX_TENANT_ID` | No | Loaded by configuration. The sandbox currently checks the Admin role only. | `<workspace-uuid>` |
| `ARGUS_TEST_IDENTITIES_JSON` | No | Server-side sandbox test identity configuration | `<test-identities-json>` |
| `ENABLE_REAL_REMEDIATION` | For live response only | Enables live Graph mutations, defaults to false | `false` |
| `ARGUS_TENANT_SECRETS_JSON` | For environment-managed tenant credentials | Server-side settings keyed by workspace UUID, including Graph credentials and optional `wazuh` settings | `{}` |
| `ARGUS_CONFIG_ENCRYPTION_KEY` | To save connector settings | Fernet encryption key | `<fernet-key>` |
| `ARGUS_LEGACY_TENANT_ID` | For single-token receiver assignment or hosted environment fallback | Application workspace UUID for shared environment settings | `<workspace-uuid>` |
| `ARGUS_INGEST_URL` | For environment-configured bridge delivery | Bridge ingest endpoint | `https://bridge.example.test/ingest` |
| `ARGUS_INGEST_TOKEN` | For environment-configured bridge delivery or single-token receiver access | Tenant-bound bridge credential | `<bridge-token>` |
| `ARGUS_BRIDGE_KEYS_JSON` | For digest-based receiver credentials | Maps SHA-256 token digests to `tenant_id` and `index` | `<token-assignment-json>` |
| `ARGUS_BRIDGE_CONNECTORS_JSON` | For receiver forwarding | Connector settings keyed by workspace UUID, then provider | `<connector-assignment-json>` |
| `ARGUS_LOG_DIR` | Set for receiver deployments | Writable log directory collected by Wazuh | `/var/log/argus` |
| `ARGUS_LOG_FILENAME` | No | Receiver log filename | `itdr-events.json` |
| `ARGUS_RECEIVER_PORT` | No | Flask development server port | `8787` |
| `WAZUH_INDEXER_BASE` | When the indexer differs from the local default | Wazuh Indexer base URL | `https://indexer.example.test:9200` |
| `WAZUH_ALERTS_INDEX` | For single-token receiver deployments | Tenant-exclusive Wazuh index or pattern | `wazuh-workspace-a-*` |
| `WAZUH_USER` | For an indexer login other than the default | Indexer username read by the receiver | `<indexer-user>` |
| `WAZUH_USERNAME` | No | App-side alias for `WAZUH_USER` | `<indexer-user>` |
| `WAZUH_PASSWORD` | For password-authenticated indexer reads | Indexer password | `<indexer-password>` |
| `WAZUH_VERIFY_SSL` | No | Indexer TLS verification, defaults to true in code | `true` |
| `WAZUH_ENDPOINT` | No | Loaded by app configuration but unused for audit reads | `https://indexer.example.test:9200` |
| `AI_MODE` | No | Generator backend, `local` for Ollama or a remote provider label | `local` |
| `OLLAMA_HOST` | No | Ollama base URL | `http://127.0.0.1:11434` |
| `OLLAMA_MODEL` | No | Ollama model identifier | `llama3` |
| `LLM_BASE_URL` | For a custom compatible endpoint | Remote AI base URL | `https://llm.example.test/v1` |
| `LLM_API_KEY` | For keyed remote AI unless an applicable alternative is set | OpenAI-compatible API key | `<ai-key>` |
| `LLM_MODEL` | No | Preferred remote model | `<provider-model>` |
| `OPENAI_API_KEY` | No | Remote generator fallback key | `<openai-key>` |
| `OPENAI_MODEL` | No | Remote generator fallback model | `gpt-4o-mini` |
| `GROQ_API_KEY` | No | Groq key for environment-backed workspace AI | `<groq-key>` |
| `GROQ_MODEL` | No | Workspace AI fallback model | `<groq-model>` |
| `ARGUS_TEST_POSTGRES_CONTAINER` | For optional PostgreSQL RLS tests | Disposable test container name | `argus-v2-verification-postgres` |

## Roles & permissions

| Capability | Admin | SOC Analyst | Read-Only Auditor |
|---|---|---|---|
| View workspace telemetry and export reports | Yes | Yes | Yes |
| Ingest telemetry, use AI/Sigma tools, forward workspace telemetry | Yes | Yes | No |
| Configure integrations, run connector checks, clear telemetry | Yes | No | No |
| Approve and execute response actions | Yes | No | No |
| Use the Red Team sandbox | Yes | No | No |

## Response playbooks

The tiered executor in `modules/remediation.py` requires explicit Admin approval. The Threat Response & AI Center offers separate Admin buttons for Revoke Sessions, Disable Account, and Re-enable Account, each applying only its named action in Live mode or recording a dry-run preview. Confirmed live actions write an `INCIDENT_RESPONSE` audit event, and re-enablement marks the incident as reopened.

| Severity | Playbook |
|---|---|
| Low | Record only |
| Medium | Revoke sign-in sessions |
| High | Revoke sessions, then disable the account |
| Critical | Revoke sessions, disable the account, add the IP to the blocking Named Location, then notify the SOC |

- AI recommends severity and actions. An Admin authorizes execution. Simulation is the default and performs no Graph writes.
- Live actions require tenant-specific Graph credentials, application permissions and admin consent, plus protected emergency-account configuration. Session revocation is irreversible.
- A unique run ID prevents playbook replay. Failed steps stop subsequent actions, and uncertain outcomes are recorded as `UNKNOWN`. Reconcile upstream state before retrying.
- Critical requires protected network configuration, an HTTPS SOC webhook, and a pre-provisioned enabled Conditional Access block policy referencing a non-trusted Named Location.

## Database & deployment essentials

- Apply [schema.sql](supabase/schema.sql) to a new database. To upgrade a database, stop writers, take a backup, and apply [002](supabase/migrations/002_tenant_isolation.sql) then [003](supabase/migrations/003_live_workspace.sql). Before 002, set `argus.legacy_tenant_id` to the workspace UUID that owns unassigned rows in the same SQL connection.
- For rollback, stop writers, reconcile post-backup writes, and restore the backup with its matching application version. Database rollback cannot undo Graph changes.
- Hosted sign-in uses TOTP MFA by default in the app and database. Organization signup provisions a workspace and its initial Admin. Assign access to a workspace through trusted administration of `public.tenant_memberships`.
- Connector saves use a Fernet key in `ARGUS_CONFIG_ENCRYPTION_KEY`. Keep the key available for recovery. For live Graph response, configure `entra_tenant_id`, `client_id`, `client_secret`, and `protected_accounts` through tenant connector settings or `ARGUS_TENANT_SECRETS_JSON`.
- Run `receiver:app` behind a production WSGI server and TLS reverse proxy. Bind each credential to its workspace and an exclusive Wazuh index or pattern using `ARGUS_BRIDGE_KEYS_JSON` or the single-token settings in the table. Never share an index across tenants. Route logs under `ARGUS_LOG_DIR` to the assigned index. Digest-bound logs use a workspace subdirectory, and the single-token log is at the root. Enable indexer TLS verification.

Production use requires validation in an authorized staging environment of hosted Supabase Auth and MFA, two-tenant RLS, real connector delivery, Graph permissions, Conditional Access scope, and backups.

## Testing

```
python -m pip install pytest
python -m pytest -q
python -m unittest discover -s tests -v
python -m compileall app_ui.py receiver.py modules tests
```

Tests never run against real Entra ID. Docker is used only for the optional PostgreSQL RLS tests, which run when `ARGUS_TEST_POSTGRES_CONTAINER` is set to `argus-v2-verification-postgres`, the required disposable PostgreSQL container name. The repository has no Dockerfile or Compose file.

## License

[MIT License](LICENSE).

## Credits

Rasul Kazimov, Huseyn Huseynov, Aydin Erebov, and Ferid Abdullayev.
