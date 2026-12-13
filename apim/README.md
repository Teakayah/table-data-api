# Table Data API in Azure API Management

The consumer API publishes five parameterized routes under APIM: `GET /api/v1/tables`, `GET /api/v1/tables/{catalog}/{schema}/{table}/schema`, `POST /api/v1/tables/{catalog}/{schema}/{table}/query`, `GET /api/v1/tables/{catalog}/{schema}/{table}/records/{record_id}`, and `POST /api/v1/tables/{catalog}/{schema}/{table}/aggregate`. Admin Console continues to use the private management API (`POST /api/v1/tables/publication-requests`, `/api/v1/admin/*`, health, and exports remain excluded from APIM).

- [OpenAPI consumer contract](table-data-v1.openapi.json) is the file to import into APIM. It is generated from the FastAPI schema. Its two operation IDs are stable across imports.
- [APIM settings worksheet](openapi-import.yaml) records the choices to enter in Azure. [Policy XML](policy-table-data-api.xml) applies at API scope.
- [Developer quickstart](../docs/developer-guide.md) covers the two identity flows and sample requests. [Gateway diagnostics](gateway-diagnostics.kql) links Azure Monitor results to Admin Console.

## Values for each environment

| Setting | Value |
|---|---|
| `entra-tenant-id` | Entra tenant GUID shared by the gateway and backend. |
| `table-data-api-audience` | API app registration's client ID GUID. Match backend `API_AUDIENCE` and the `aud` claim in its Entra v2 access tokens. |
| Backend `API_SCOPE_URI` | Application ID URI, for example `api://<api-client-id>`. In the developer portal's OAuth configuration, use this URI followed by `/TableData.Read`. |
| `table-data-api-backend-url` | Private HTTPS origin reachable from APIM. API operation paths already include `/api/v1`. |
| `table-data-developer-portal-origin` | Exact HTTPS origin of the Developer Portal, with no path or wildcard. |
| APIM API ID and URL suffix | `table-data-api-v1` and `table-data`. The base URL shown to clients is `https://<gateway-host>/table-data`. |

## Import a staging revision

1. Confirm that the gateway can resolve and reach the private backend over HTTPS. Create the four APIM named values above, and set the backend's Entra environment values.
2. Import [the OpenAPI JSON](table-data-v1.openapi.json) as an OpenAPI definition. Set the API ID and suffix as shown above. Set the Web service URL to the private HTTPS origin if the import form requests one. Leave the APIM version set unset for this pilot. Inspect the two imported operations and their backend paths.
3. Apply [the API-scope policy](policy-table-data-api.xml). Verify the effective policy, including inherited rules. The original Entra bearer token must reach the API. Identity, dataset grants, row filtering, and masking are evaluated by the backend and Unity Catalog.
4. The worksheet calls for a subscription key in addition to Entra authorization. Add the API to the approved governed-consumer and workload products. Provide each approved client a product subscription. Use the key in the `Ocp-Apim-Subscription-Key` header. The policy strips the header and the `subscription-key` URL parameter before forwarding. If the platform team elects Entra-only access, explicitly turn off the subscription requirement and keep the API-scope Entra policy in place.
5. Configure the [Entra OAuth authorization server for the Developer Portal test console](https://learn.microsoft.com/en-us/azure/api-management/api-management-howto-oauth2). Use a dedicated portal client and register the callback URL that APIM generates. Use the delegated read scope. Enable `idtyp` on the API registration's access tokens for workload verification. Distribute the [developer quickstart](../docs/developer-guide.md) through the Entra-protected Developer Portal, and publish it.
6. On subsequent nonbreaking changes, apply the contract and policy to a new APIM revision. Test that revision before making it current. [APIM revisions](https://learn.microsoft.com/en-us/azure/api-management/api-management-get-started-revise-api)

## Gateway diagnostics and support

1. Route APIM **GatewayLogs** to Log Analytics using the resource-specific table, `ApiManagementGatewayLogs`. Set request and response body logging to zero bytes, capture only the `X-Correlation-ID` response header for this workflow, and hide subscription-key query parameters in the API diagnostic settings. Review the destination and retention with the Azure team. [Azure Monitor setup](https://learn.microsoft.com/en-us/azure/api-management/monitor-api-management) · [Diagnostic field settings](https://learn.microsoft.com/en-us/rest/api/apimanagement/api-diagnostic/create-or-update)
2. Save [gateway-diagnostics.kql](gateway-diagnostics.kql) in the workspace and set the APIM resource ID, Admin Console origin, and environment. It returns the operation, gateway and backend status, timing, request ID, and an authenticated Admin Console link.
3. For an error that reached the service, open the link or paste the response's `X-Correlation-ID` into **API Monitor → Recent request errors**. Use **Audit** for a governed query decision. API Monitor keeps a short window of backend errors. Look up gateway rejections and older requests in Azure Monitor.

## Verify before making the revision current

| Check | Expected result |
|---|---|
| Import and routing | Exactly five consumer operations (`list-tables`, `get-table-schema`, `query-table`, `get-table-record`, `aggregate-table`). Private backend is reachable through APIM. Management, publication-requests, health, and export paths aren't published. |
| Delegated caller | Approved user can list and query. A step-up response preserves `WWW-Authenticate`. A denied dataset stays denied. |
| Managed identity | Assigned app role and approved workload mapping work together. An unmapped workload is denied. No APIM identity is substituted for the caller. |
| Throttling and browser | Rate-limit response returns `429` and `Retry-After`; the portal can read the correlation and challenge headers. |
| Support | A gateway rejection and a backend rejection can each be found by their response ID in Azure Monitor. The backend rejection is also searchable in Admin Console. Confirm captured diagnostics contain only the intended operational data. |
| Query cache & freshness headers | `policy-table-data-api.xml` permits `If-None-Match` in CORS `allowed-headers` and exposes `X-Cache`, `X-Cache-Age`, `X-Cache-TTL`, `ETag`, `X-Data-Freshness`, `Deprecation`, and `Sunset` alongside `X-Correlation-ID`, `WWW-Authenticate`, and `Retry-After` in CORS `expose-headers`, while preserving gateway `Cache-Control: no-store`. |

Regenerate the JSON contract after changing either published API operation and verify release readiness with the APIM pre-publish gate:

```bash
python scripts/export_openapi.py
python scripts/export_apim_openapi.py
python scripts/apim_publish_check.py
python -m pytest -q tests/test_apim_contract.py
```
