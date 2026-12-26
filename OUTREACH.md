# Responsible outreach — worst official configs, verified

Approval-gated. Nothing here has been sent. Verify each draft again
before sending; do not tag anyone publicly with a score.

## What verification found

The original worst scores were mostly scanner false positives, not
vendor problems. Verified 2026-12-26/27 against vendor docs/GitHub,
no endpoint probing:

- OAuth discovery on first connect is invisible in config text:
  Cloudinary (5 of 6 servers), Supabase, Chipp, WhatsApp Agent,
  Straddle API, BigQuery (OAuth + IAM).
- Intentionally public read-only: BoardWise, MyMemoryBank,
  TechFabric read tools, Straddle Docs.
- Multi-server configs stacked the same no-auth finding per endpoint:
  Cloudinary 6x (-90) scored 2/F, TechFabric 3x scored 47/F.
- Loopback plain HTTP is local transport, not remote exposure:
  Eagle, Rive, Root Signals, StarRocks, Zeptap, DB Wizard.
- Placeholder secrets are documentation, not leaks: THIRI
  `sk_live_your_key`, AWS `optional-tag-key...`.
- `retrieval` matched the shell signal `eval`; `example.com` matched
  the search signal `exa`.

Scanner fixes (Python + JS parity, regression tests): no-auth is one
aggregated medium finding per config; a remote endpoint alone is an
egress leg, not untrusted content; loopback/template hosts exempt
from plain-HTTP and no-auth; placeholder env secrets exempt;
word-boundary shell/search signals; API-key references no longer
count as private-data access.

Corrected official scan: 1,364 listings checked, 1,009 documented
configs scanned, average 92.9/100, median 92, grades 987 A / 15 B /
7 C / 0 D / 0 F. 679 of 1,009 (67.3%) show no visible authentication
in config text. 180 (17.8%) unpinned installs. 1 config completes
the trifecta on config text alone.

The honest headline is documentation, not danger: two-thirds of
official configs do not show their auth model, so a user pasting one
cannot tell OAuth from open. Vendors can fix that in one line.

## Verdict table (original worst ~20)

| Server | Was | Verdict | Reason | Notify |
|---|---:|---|---|---|
| Cloudinary | 2/F | False positive + 1 doc issue | OAuth default on 5/6; MediaFlows needs `cld-*` headers, bundle omits them | Yes, doc draft |
| TechFabric | 47/F | False positive | Public read-only + OAuth step-up for writes | No |
| AWS Bedrock KB Retrieval | 59/D | False positive + real unpinned | `retrieval` matched `eval`; placeholder tag key; `uvx ...@latest` real | Optional, pin draft |
| BoardWise | 60/D | False positive | Intentionally public read-only, vendor says leave auth blank | No |
| DB Wizard | 60/D | FP + conditional doc issue | Localhost example fine; docs generalise to `http://<host>` with Bearer, no TLS guidance | Optional draft |
| DINO-X | 60/D | Documentation issue | Recommended config puts real API key in URL query | Yes |
| Google BigQuery | 60/D | Documentation issue | OAuth + IAM, but no dynamic registration; bare URL incomplete | No, Google-managed |
| Learning Commons KG | 60/D | Documentation issue | API key header required, listed config omits it | Yes |
| MyMemoryBank | 60/D | False positive | Intentionally public read-only | No |
| Straddle | 60/D | False positive | Public docs + Bearer env key, vendor pattern | No |
| Supabase | 60/D | False positive | OAuth dynamic registration; scope params optional | No |
| WhatsApp Agent | 60/D | False positive | OAuth 2.1 + PKCE, documented | No |
| Chipp | 62/D | False positive | OAuth 2.0 + PKCE documented | No |
| Eagle / Rive / Root Signals / StarRocks / Zeptap | 62/D | False positive | Loopback HTTP local transport | No |
| Integration App | 62/D | Documentation issue | Token-in-URL SSE example pattern | Yes |
| Milvus | 62/D | False positive | Template host `your_sse_host` | No |
| THIRI | 60/D | Real, minor | 3x unpinned `npx -y`; placeholder key is fine | Optional |
| Iris | 67/C | Real, minor | Shell capability + unpinned install | Optional |

Evidence: cloudinary.com/documentation/cloudinary_llm_mcp,
github.com/cloudinary/mcp-servers, supabase.com/docs/guides/ai-tools/mcp,
docs.cloud.google.com/mcp/configure-mcp-ai-application,
chipp.ai/docs/guides/mcp/authentication,
github.com/calypso-so/whatsapp-agent-mcp,
docs.learningcommons.org/knowledge-graph/using-knowledge-graph/mcp-server,
github.com/learning-commons-org/agent-skills,
github.com/IDEA-Research/DINO-X-MCP, boardwise.online/mcp-server,
mymemorybank.app/mcp-server, techfabric.com/mcp-servers,
docs.straddle.com/developer-tools/mcp/overview.

## Drafts (approval-gated, GitHub issue style)

### 1. DINO-X — github.com/IDEA-Research/DINO-X-MCP

Title: Docs: hosted config puts the API key in the URL query string

The recommended hosted setup is
`https://mcp.deepdataspace.com/mcp?key=your-api-key`. Once a user
pastes a real key there, it lands in config files, logs, and
screenshots. The server already supports `Authorization: Bearer`
via `AUTH_TOKEN` for HTTP mode.

Would you consider documenting a header-based config for the hosted
endpoint, or warning against committing the `?key=` form? Happy to
open a PR for the README if that helps.

Context: found while scanning documented official MCP configs with
Trifecta (static analysis, no probing):
https://sjsingh101.github.io/trifecta/

### 2. Learning Commons — github.com/learning-commons-org/agent-skills

Title: MCP config example missing the API key header

The Knowledge Graph MCP server requires a Platform API key
(`Authorization: Bearer $LC_API_KEY` / `x-api-key`), but the config
as listed on mcpservers.org is the bare URL with no header. Anyone
copying that gets a failing or gated connection and cannot tell why.

Could the listed example include the header placeholder, matching
this repo's quick start? Found via a static scan of documented
official configs, no probing: https://sjsingh101.github.io/trifecta/

### 3. Cloudinary — github.com/cloudinary/mcp-servers

Title: Remote config bundle: MediaFlows entry omits its auth headers

The combined remote config lists six servers with bare URLs. Five
use OAuth by default, which is clear from the docs. MediaFlows is
the exception: it needs `cld-cloud-name` / `cld-api-key` /
`cld-secret` headers, and the bundle entry does not show them, so
that one server fails auth while the others connect.

Could the bundle example add the MediaFlows headers (placeholders),
or note the exception next to the bundle? Found via a static scan
of documented official configs: https://sjsingh101.github.io/trifecta/

### 4. Integration App — github.com/membranehq/mcp-server

Title: Docs: SSE example passes the token in the URL

The documented config is `https://<HOSTED_MCP_SERVER_URL>/sse?token=...`.
Tokens in URLs end up in logs and history once real values replace
the placeholder. If the hosted server accepts an Authorization
header, documenting that form would be safer. If not, a one-line
warning next to the example would help.

Found via a static scan of documented official configs, no
probing: https://sjsingh101.github.io/trifecta/

### 5. AWS Bedrock KB Retrieval — awslabs (optional, low priority)

Title: Pin the uvx package version in the documented config

The example installs `awslabs.bedrock-kb-retrieval-mcp-server@latest`
via uvx, so the tool list can change after a user approves it.
Pinning an exact version in the example, with a note to bump it,
would make the documented setup reproducible.

### 6. THIRI — bluesprince/thiri-mcp (optional, low priority)

Title: Pin the npx package version in the documented config

The example config launches `@bluesprincemedia/thiri-mcp` with
`npx -y` and no version, three times. Pinning an exact version
would stop the tool list drifting between approvals.

### 7. DB Wizard — github.com/srmadscience/mcpdbwizard-open (optional)

Title: Docs: remote example sends Bearer token over plain HTTP

The localhost example is fine. The generalised form,
`http://<host>:8080/mcp/<owner>/<config>` with a Bearer token,
would expose that token on any non-local deployment. Could the
connecting page state HTTPS is required beyond localhost, or show
an https example for remote use?

### 8. Root Signals — github.com/root-signals/root-signals-mcp (optional)

Title: Docker example publishes MCP port on 0.0.0.0 without client auth

The client config points at localhost, but the recommended Docker
run publishes `-p 0.0.0.0:9090:9090` with the API key server-side
and no client authentication in the snippet. Anyone who can reach
that port can spend the key. Binding to 127.0.0.1 in the example,
or documenting client auth for exposed deployments, would close it.
