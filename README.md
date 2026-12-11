# SUNET Auth Server

A production-ready [GNAP (Grant Negotiation and Authorization Protocol)](https://datatracker.ietf.org/doc/html/rfc9635) authentication server implementation, part of the eduID IAM suite.

[![CodeQL](https://github.com/SUNET/sunet-auth-server/actions/workflows/codeql-analysis.yml/badge.svg)](https://github.com/SUNET/sunet-auth-server/actions/workflows/codeql-analysis.yml)
[![License](https://img.shields.io/badge/License-BSD_2--Clause-blue.svg)](https://opensource.org/licenses/BSD-2-Clause)

## Overview

SUNET Auth Server is an authentication server that implements the GNAP protocol (RFC 9635), allowing users to request JWT access tokens using various authentication methods including mutual TLS, JWKs, and SAML2. It supports both dynamic and static client configuration.

### Key Features

- **GNAP Protocol**: Full implementation targeting RFC 9635
- **Multiple Authentication Methods**:
  - Mutual TLS (mTLS) with certificate validation
  - JWK-based authentication (JWS, detached JWS and HTTP Message Signatures `httpsig`)
  - SAML2 Service Provider integration
  - Certificate Authority (CA) trust validation
- **Trust Frameworks**:
  - TLS-FED (TLS Federation) metadata support
  - SAML metadata trust (MDQ - Metadata Query Protocol)
  - Custom CA certificate chains
- **User Interaction**: Redirect and user code start modes, with an explicit resource owner consent step bound
  to the browser that started the interaction
- **Flexible Configuration**: Support for both static and dynamic client registration
- **Production-Ready**: Built with FastAPI, includes health checks, comprehensive logging, and Docker support

## Quick Start

### Prerequisites

- Python 3.13+
- MongoDB (for transaction state storage)
- Docker (optional, for containerized deployment)

### Installation

1. **Clone the repository**:
   ```bash
   git clone https://github.com/SUNET/sunet-auth-server.git
   cd sunet-auth-server
   ```

2. **Install dependencies using uv**:
   ```bash
   uv pip sync requirements.txt
   ```

   Or using pip:
   ```bash
   pip install -r requirements.txt
   ```

3. **Configure the server**:
   Create a configuration file (YAML or environment variables). See [Configuration](#configuration) section.

4. **Run the server**:
   ```bash
   uvicorn auth_server.run:app --host 0.0.0.0 --port 8080
   ```

### Docker Deployment

```bash
# Build the image
docker build -t sunet-auth-server .

# Run the container
docker run -p 8080:8080 \
  -e app_name=auth-server \
  -e app_entrypoint=auth_server.run:app \
  -e AUTH_TOKEN_ISSUER=https://your-domain.com \
  -e MONGO_URI=mongodb://mongo:27017/auth_server \
  sunet-auth-server
```

## Configuration

The server is configured using environment variables or a YAML configuration file. Key configuration options include:

### Essential Settings

| Variable | Description | Default |
|----------|-------------|---------|
| `AUTH_TOKEN_ISSUER` | JWT token issuer identifier (required) | - |
| `AUTH_TOKEN_AUDIENCE` | JWT token audience | None |
| `AUTH_TOKEN_EXPIRES_IN` | Token expiration time | 10 hours |
| `ALLOW_BEARER_TOKENS` | Allow clients to request bearer access tokens. When `false` a request with the `bearer` flag is refused with `invalid_flag`, see [Key-bound access tokens](#key-bound-access-tokens) | `true` |
| `MONGO_URI` | MongoDB connection string | None |
| `MONGO_SERVER_SELECTION_TIMEOUT` | Server selection timeout of the SAML Mongo client | 2 seconds |
| `MONGO_CONNECT_TIMEOUT` | Connect timeout of the SAML Mongo client | 2 seconds |
| `MONGO_SOCKET_TIMEOUT` | Socket timeout of the SAML Mongo client | 3 seconds |
| `KEYSTORE_PATH` | Path to JWKS keystore file | `keystore.jwks` |
| `USER_CODE_BLOCK_ENABLED` | Block clients (by IP) with too many failed user code attempts, see [User code guessing](#user-code-guessing) | `true` |
| `USER_CODE_MAX_FAILURES_PER_IP` | Failed user code attempts per client IP and window before the IP is blocked | 30 |
| `USER_CODE_FAILURE_WINDOW` | Length of the fixed window failures are counted in, and of the block | 10 minutes |
| `USER_CODE_CLIENT_IP_HOPS` | Exact number of values `X-Forwarded-For` must have (the proxy overwrites it), `0` ignores the header | 1 |
| `SIGNING_KEY_ID` | Key ID for signing tokens | `default` |

### Authentication Flows

Enable specific authentication flows using the `AUTH_FLOWS` configuration:

```yaml
auth_flows:
  - ConfigFlow      # Static client configuration
  - CAFlow          # Certificate Authority validation
  - MDQFlow         # SAML metadata query
  - TLSFEDFlow      # TLS Federation metadata
  - InteractionFlow # User interaction (SAML2 SP)
  - TestFlow        # Testing purposes only
```

### SAML2 Configuration

For SAML2 Service Provider functionality:

```yaml
pysaml2_config_path: /path/to/saml2_config.py
saml2_discovery_service_url: https://ds.example.com
saml2_single_idp: https://idp.example.com/metadata  # Optional: skip discovery
```

The SAML2 SP is implemented with [pygamlastan](https://github.com/kushaldas/pygamlastan) using its
pysaml2 compatible `pygamlastan.compat.saml2` module (no `xmlsec1` binary needed). The settings file
(`pysaml2_config_path`, a Python module with a dict named `pysaml2_config_name`) keeps the pysaml2 format and
existing files that only import `saml2` or `saml2.<module>` for modules the compat package also provides (for
example `saml2.attributemaps`, `saml2.config`, `saml2.saml`) load unchanged, those imports are served by the compat
module while the file is loaded (a deprecation warning is logged, import from `pygamlastan.compat.saml2` instead).
Other pysaml2 modules (for example `saml2.entity_category.*`) are not available and fail with an error that names
the module, the settings file needs to be migrated.

The SAML2 settings are loaded and the SP is built at startup when `pysaml2_config_path` and `mongo_uri` are set, a
broken settings file stops the server from starting. A Mongo that is down at startup only logs a warning, the SP is
then built on first use. If Mongo can not be reached while handling a SAML request the answer is 503.

Things to be aware of when upgrading from pysaml2:

- `want_response_signed` defaults to `True` and `want_assertions_signed` to `False`, the same as pysaml2 and as
  pygamlastan itself (they are set explicitly when the settings omit them). Set them in the `sp` section of the
  settings to override. pygamlastan treats each as a hard requirement, so an IdP that signs only the assertion needs
  `want_response_signed: False` and `want_assertions_signed: True`, and a deployment that must have both signatures
  sets `want_assertions_signed: True`.
  Setting BOTH to `False` disables all signature verification (an unsigned response is accepted): this is
  permissive, only for tests, and must never be used in production. A CRITICAL line naming the settings file is
  logged at load when both are `False` and `testing` is not set. Validate a real signed response from each
  production IdP before rollout.
- XMLDSig verification runs in pygamlastan's native code, pinned exactly (`pygamlastan==0.7.0`). The signature tests
  in `test_saml_sp.py` are its acceptance test, run them when bumping the pin.
- `want_assertions_or_response_signed` (either signature is enough) is not supported, the SAML client ignores it. With
  `want_response_signed` and `want_assertions_signed` both `False` the settings are refused at load, because they
  would accept unsigned responses. Set one of the two to `True`.
- `eduPersonTargetedID` is not supported, the compat layer does not deliver NameID valued attributes. An assertion
  with neither `eduPersonPrincipalName` nor `eduPersonUniqueId` is rejected (HTTP 400), as no subject identity
  could be put in the token.
- Metadata sources `local`, `remote` (https, with `cert`) and `mdq` (`{"url": ..., "cert": ...}`) are supported.
  A bare url string (`"mdq": ["https://mdq.example.com/"]`, the pysaml2 form) is accepted as `{"url": ...}`.
  A `cert` pinning the federation signing key is strongly recommended for `mdq`: it makes a signed document
  mandatory. Without it the metadata is trusted on the HTTPS connection only (a warning is logged at config load).
  An `http://` MDQ url without a `cert` is currently ALLOWED by default outside `testing`, with a `SECURITY` warning
  logged at config load (compatibility with deployed settings). An explicit `allow_http: false` refuses it
  (RuntimeError). This default will flip to refusing later: use https or
  pin a `cert` (the signature then authenticates the metadata, so http is allowed). An MDQ fetch (also in MDQFlow)
  that started as https and ended on an http url after redirects is refused (error logged, fail closed).
  Per `mdq` entry (dict form) there are two knobs for internal/test servers, unknown keys and non-boolean values are
  rejected at config load:
  - `allow_http` (default unset, which currently means allowed with a `SECURITY` warning, see above; `false` refuses
    an `http://` url without a `cert` outside `testing`, `true` allows it explicitly). The metadata is
    then trusted on an unauthenticated channel and a network attacker can replace the IdP signing keys, a WARNING is
    logged at config load. Not needed with a pinned `cert`. It only applies to a url that starts as http: an https
    source is never downgraded, such a redirect is still refused.
  - `tls_ca: /path/ca.pem` uses that PEM CA (or the self-signed server cert) as the trust anchor for this source
    only (validated at config load). The safer option for a self-signed server. `tls_verify: false` (default `true`)
    turns TLS verification off for this source only, logs a WARNING, and is trust-on-nothing unless a `cert` is
    pinned. `tls_ca` together with `tls_verify: false` is a config error.
  - `freshness_period` is an ISO 8601 duration (e.g. `P0Y0M0DT0H10M0S` or `PT10M`) and sets the cache lifetime of
    entities from this source. It must be greater than zero and at most `P1D`, anything else is a config error.
    Default one hour, still capped by `validUntil`, and the `MDQ_MAX_STALE_SECONDS` grace still applies.
  Example: `"mdq": [{"url": "https://mdq.internal:8443/", "tls_ca": "/etc/ssl/internal-ca.pem"}, `
  `{"url": "http://mdq.test:8080/", "allow_http": True}, {"url": "http://pyff:8080", "freshness_period": "PT10M"}]`.
  MDQ entities are fetched from `<url>/entities/{sha1}<hash>` on demand and cached for `freshness_period` (default one hour, or until
  `validUntil`). A document without `validUntil` is refused (as the library does for `remote` sources). If a refresh
  fails the last good copy is kept for at most one more hour (`MDQ_MAX_STALE_SECONDS`), never past its `validUntil`.
  The request handlers prefetch the IdP metadata, a lookup inside the event loop that was not
  prefetched is refused (fail closed) and never blocks the loop. Concurrent lookups of one entity share one fetch.
- Metadata expiry (`local` and `remote` sources): the SAML SP is a process-lifetime singleton, so every entity keeps
  its effective `validUntil` (also one inherited from an enclosing `EntitiesDescriptor`). A lookup (`[]`, `get`, `in`,
  `name`, `service`, `single_sign_on_service`, iteration, `only_idp`) past it fails closed like a missing entity
  (KeyError / unknown entity) and logs an error naming the entity. No I/O happens in lookups. Sources are reloaded from
  async code (request handlers via `prefetch_idp_metadata`, and at startup) once they are half way (at least 60 s) to
  their earliest `validUntil`, with the same loader and checks as at config load (https only, size limit, `cert`
  signature over the root, expiry). A local file is re-read the same way, so replacing the file is enough. The reload
  runs on a dedicated single thread (the compat loader is sync urllib), one reload per source at a time. While the
  copy is still valid the reload runs in the background and the old copy is served. A failed reload (retried every 60 s)
  keeps the last good copy only until its own `validUntil`, never longer. A source that is already expired is awaited by
  the request that finds it. A local file past its `validUntil` that is not replaced makes lookups fail (the IdP
  gets refused) until it is replaced, no restart is needed. Refresh is request driven, an idle worker reloads on the next
  login.
- Trust model: the IdP allow-list check in `/saml2/sp/discovery-response` applies only when the settings enumerate
  `idp`. With metadata/MDQ-only settings any IdP in that metadata is trusted, so the metadata source (the
  federation) decides which IdPs are accepted. Entities without an IDPSSODescriptor are always refused.
- Responses are only accepted from the IdP the request was sent to. The IdP is stored per request id in
  the collection `saml_outstanding_query_idps`, next to the unchanged string-valued `pysaml2_outstanding_queries`, so
  workers from before the upgrade can still handle those requests. Outstanding requests without an IdP entry
  (stored before the upgrade) do not know their IdP, they are only accepted when the IdP can be determined from the settings (one IdP).
- Assertion replay protection is stored in MongoDB (collection `saml_replay_cache`), shared by all workers.
- `xmlsec_binary` and `attribute_map_dir` in the settings are ignored. No identity (session) cache is kept, as
  single logout is not used.

### TLS-FED Metadata

Configure TLS Federation metadata sources:

```yaml
tls_fed_metadata:
  - remote: https://metadata.tls-fed.org/federation.json
    jwks: /path/to/trust/jwks.json
    strict: true
  - local: /path/to/local/metadata.json
    jwks: /path/to/trust/jwks.json
```

#### TLS federation metadata caching

Metadata is refreshed in the background once it passes its `renew_at` time (the metadata's `cache_ttl`, or
`tls_fed_metadata_cache_ttl` as default). Failed refreshes are retried with exponential backoff starting at
`tls_fed_metadata_retry_interval`, never longer than `tls_fed_metadata_cache_ttl` or `tls_fed_metadata_stale_grace`.
While refreshes fail, the last good metadata is served for at most `tls_fed_metadata_stale_grace` after `renew_at`
(default 5 minutes). After that the source is dropped and its entities are rejected (fail closed), even if the
metadata has not reached its `exp` yet. `tls_fed_metadata_stale_grace` must be at least
`tls_fed_metadata_retry_interval`, and the retry interval and cache ttl must be greater than zero. Requests only wait
for a metadata source that has never loaded successfully, bounded by `http_client_timeout`.

### Static Client Configuration

Configure pre-registered clients:

```yaml
client_keys:
  client-id-1:
    proof:
      method: mtls
    cert: "-----BEGIN CERTIFICATE-----\n..."
    claims:
      scope: "example.org"
      custom_claim: "value"
```

### Key Proofs (httpsig, jws and jwsd)

#### httpsig

`httpsig` (RFC 9635 7.3.1, RFC 9421 and RFC 9530) is supported for keys sent by value (public JWK) and for keys
in `client_keys`. The proof is given either as a string or as an object:

```json
"proof": "httpsig"
"proof": {"method": "httpsig", "alg": "ecdsa-p256-sha256", "content-digest-alg": "sha-512"}
```

- String form: the algorithm comes from the `alg` (a JWS name) of the JWK, which is then required. Supported:
  `ES256` (ecdsa-p256-sha256), `ES384` (ecdsa-p384-sha384), `RS256` (rsa-v1_5-sha256), `PS512` (rsa-pss-sha512)
  and `EdDSA` (ed25519, an `OKP` JWK with `crv` `Ed25519`). The Content-Digest algorithm is `sha-256`.
- Object form: `alg` is required and must match the key (and the JWK `alg` if there is one).
  `content-digest-alg` is `sha-256` (default) or `sha-512`.
- The JWK needs a `kid`, it must be the `keyid` of the signature. Private keys (`d` etc.) sent by value are
  rejected. HMAC (`oct` keys) is not supported. The algorithm is never taken from the message, an explicit `alg`
  signature parameter is rejected.
- Signature parameters: `tag` must be `gnap`, `created` is required and must be at most
  `proof_httpsig_max_age` old (and not more than `proof_httpsig_clock_skew` in the future), `expires` must not
  have passed. A signed `nonce` is required by default and can only be used once per key.
- Covered components: `@method` and `@target-uri` always, `content-digest` when the request has a body and
  `authorization` for requests carrying an access token (continuation and token management requests).
- Several signatures can be sent. The request is accepted if one of them is valid.
- Requests to `/continue` and `/token` must be signed with the key of the grant request.

Nonces are stored in MongoDB (`proof_nonces`, expiring). Without `mongo_uri` they are only remembered by the
running process, which does not protect a deployment with several workers or instances.

| Variable | Description | Default |
|----------|-------------|---------|
| `PROOF_HTTPSIG_MAX_AGE` | How old a signature's `created` may be | 5 minutes |
| `PROOF_HTTPSIG_CLOCK_SKEW` | Accepted clock difference between client and server | 30 seconds |
| `PROOF_HTTPSIG_REQUIRE_CONTENT_TYPE` | Require `content-type` to be signed when there is a body | `false` |
| `PROOF_HTTPSIG_NONCE_REQUIRED` | Require a signed `nonce`. Disabling it leaves requests replayable until `proof_httpsig_max_age` expires | `true` |
| `PROOF_EXTERNAL_BASE_URL` | Scheme and authority clients sign, see below | None |

#### jws and jwsd

The `created` header of the proof must be at most `proof_jws_max_age` old and not more than `proof_jws_clock_skew` in
the future.

| Variable | Description | Default |
|----------|-------------|---------|
| `PROOF_JWS_MAX_AGE` | How old the `created` of a proof may be | 5 minutes |
| `PROOF_JWS_CLOCK_SKEW` | How far in the future the `created` of a proof may be | 30 seconds |

#### Running behind a proxy

`@target-uri` (httpsig) and `uri` (jws and jwsd) must match the URL the client used. A proxy that terminates TLS or
rewrites host or port makes the server see another URL than the client signed. Either set
`proof_external_base_url` to the public base URL (scheme, host and port only, no credentials, path, query or
fragment, for example `https://auth.example.com`), which is the recommended option, or run uvicorn/gunicorn with proxy
headers support (`--proxy-headers --forwarded-allow-ips=<proxy address>`) so the scheme and host are restored.
The path and query must be the same after the proxy as they were for the client. The auth server reads two forwarded
headers itself: `X-Forwarded-For`, for [user code guessing](#user-code-guessing), and `Client-Cert`, the client
certificate for `mtls` proofing (see [mTLS trust boundary](#mtls-trust-boundary)). The proxy must overwrite both and
never pass on a client supplied value.

If you use `--forwarded-allow-ips`, list only the proxy address. Any address in that list can set the scheme and host
the server reconstructs, so a broad list (such as `*` or client-routable space) lets a client sign a forged authority
and the URI binding loses its meaning.

Note that the default `--forwarded-allow-ips='*'` in `docker/start-fastapi.sh` makes uvicorn trust every sender: it
sets `request.client.host` (and the IP in the gunicorn access log) to the left-most `X-Forwarded-For` value, which a
client controls. The user code limiter therefore parses the header itself and does not use `request.client.host` while
the header is present.

### User code guessing

User codes are short, so the app limits attempts on `POST /interaction/code` per client IP. After
`user_code_max_failures_per_ip` failed attempts (unknown code) within
`user_code_failure_window` the IP gets `429 Too Many Requests` with a `Retry-After` header until the window ends. An attempt is
reserved atomically before the code is looked up, so a burst of parallel guesses can not exceed the limit. The
reservation is given back when the code matches a transaction (a success, or a code that is no longer usable). Blocked
requests do not look the code up and are not counted, and a successful attempt does not reset the counter. IPv6
clients are counted per /64. If MongoDB is unavailable the limiter fails open and logs an error (at most once per minute).

The form is protected by a CSRF token (hidden field plus cookie). A request without a matching pair gets `403` before
the attempt is reserved, so it is never counted and a page on another site can not spend the budget of a visitor.

Trade-off: everyone behind one address (NAT, a campus, or one IPv6 /64) shares one budget, and a typo counts as a
failure. Size `user_code_max_failures_per_ip` (default 30) for the largest NAT in front of the service.

The client IP is taken from `X-Forwarded-For`, using the overwrite model: the proxy must REPLACE the header with the
address it saw, so the header has exactly `user_code_client_ip_hops` values and the client is the first one. `1`
(default) means exactly one value. Use `2` if the inner haproxy also has `option forwardfor` and so appends the address
of the outer haproxy (the client is still the first value). `0` ignores the header and uses the socket peer. Note
that `0` only gives the real socket peer if uvicorn's proxy header processing is disabled. uvicorn replaces
`request.client.host` with the left-most, client controlled `X-Forwarded-For` value for every request from an address in
`forwarded_allow_ips`: with the default `'*'` that is every sender, and with a list of proxy addresses it is every request
through those proxies. Listing the proxies therefore does not make `0` safe, and a forged header then picks a fresh
limiter key for each request. Use `0` only with proxy header processing turned off (`--no-proxy-headers` for uvicorn; with
gunicorn set `forwarded_allow_ips` to an address no sender has), which also means the app sees the proxy address as the
client when it is behind one. Behind a proxy use `user_code_client_ip_hops` of `1` or more instead.

The outer haproxy must overwrite the header, and must not use `option forwardfor`, which keeps client supplied lines:

```
http-request set-header X-Forwarded-For %[src]
```

A header with another number of values, or a client value that is not an IP address, is counted under one shared key
`unknown` and logged as an error (at most once per minute, without the header content). Such a request never picks a
fresh key, but all of them share one limit. A header the client padded with extra values can therefore not evade the
limit.

- If the app is reachable without the proxy, a client can send any single value and pick its own limiter key. Only
  network rules that allow nothing but the proxy to reach the app prevent that. `forwarded_allow_ips` does not help, as
  the app reads the header itself.
- A wrong `user_code_client_ip_hops`, or a proxy that does not overwrite the header, puts every client in the shared
  `unknown` key, which locks everyone out together after a few failures. Check the error log. A wrong value that still
  parses and is a proxy address is also shared: the server logs a warning containing `check user_code_client_ip_hops`
  when the address is private or loopback, at most once an hour per worker.

The window is fixed, so an attacker can get up to twice the limit through around a window boundary. Counters are stored
in the `user_code_attempts` collection (one document per client address, about 130 bytes with its index entry, written
for every request to `POST /interaction/code` that has a valid CSRF token, as the attempt is reserved before the code is
looked up). The number of documents is bounded by the number of distinct client addresses (IPv6 grouped by /64) within
one window, as requests with another `X-Forwarded-For` shape share the key `unknown`. A TTL index removes old documents
but is optional, so that a problem with the index does not stop user code login: the expiry is always checked when
reading, but without the index the collection is never cleaned. Watch for index errors in the log. The counters are not
written with `w=majority`, so a replica set failover can reset them. MongoDB 4.2 or newer is required (pipeline
updates).

The limiter makes one MongoDB write per request, so it is not a defence against floods. Rate limiting in haproxy is
expected in front of the auth server and keeps floods away from the app and from MongoDB. This example uses the outer
haproxy, where `src` is the real client address. Check the syntax with `haproxy -c` before use.

```
backend st_user_code
    stick-table type ipv6 size 100k expire 10m store http_req_rate(10m),gpc0_rate(10m)

frontend https
    acl uc_post method POST
    acl uc_path path /interaction/code
    http-request track-sc0 src table st_user_code if uc_post uc_path
    # rate based
    http-request deny deny_status 429 if uc_post uc_path { sc_http_req_rate(0) gt 100 }
    # failure based (404 = unknown code)
    http-request deny deny_status 429 if uc_post uc_path { sc_gpc0_rate(0) ge 30 }
    http-response sc-inc-gpc0(0) if { sc_tracked(0) } { status 404 }
```

On the inner haproxy track `req.hdr_ip(x-forwarded-for,-1)` instead of `src`. The outer haproxy overwrites the header,
so it has a single value, the real client, and the inner haproxy passes it through unchanged. If the inner haproxy
also has `option forwardfor`, it appends the outer haproxy address and the client is the first of two values: use `-2`.

The failure rule counts every 404 on the route: haproxy can not tell a wrong code from a code that is no longer
usable, and both are attempts. The app only counts wrong codes, and gives a reserved attempt back for a code that
matched a transaction that is no longer usable, so the app limit is the more exact one.

## API Endpoints

### Grant Request (GNAP Transaction)

**POST** `/transaction`

Initiate a GNAP transaction to request access tokens.

#### mtls
```bash
curl -X POST https://auth.example.com/transaction \
  -H "Content-Type: application/json" \
  -d '{
    "access_token": [{
      "flags": ["bearer"],
      "access": [{"type": "example-api", "scope": "example.org"}]
    }],
    "client": {
      "key": {
        "proof": "mtls",
        "cert#S256": "HTOXGzzHrtiq_Art..."
      }
    }
  }'
```
#### Preconfigured keys in config
```bash
curl -X POST https://auth.example.com/transaction \
  -H "Content-Type: application/json" \
  -d '{
    "access_token": [{
      "flags": ["bearer"],
      "access": [{"type": "example-api", "scope": "example.org"}]
    }],
    "client": {
      "key": "configured_key_name"
    }
  }'
```

#### Expecting an interaction
```bash
curl -X POST https://auth.example.com/transaction \
  -H "Content-Type: application/json" \
  -d '{
    "access_token": [{
      "flags": ["bearer"],
      "access": [{"type": "example-api", "scope": "example.org"}]
    }],
    "client": {
      "key": {
        "proof": "mtls",
        "cert#S256": "HTOXGzzHrtiq_Art..."
      }
    },
    "interact": {
      "start": ["user_code_uri"]
    }
  }'
```
### Continue Transaction

**POST** `/continue/{continue_reference}`

Continue an in-progress GNAP transaction.

### User Interaction

**GET** `/interaction/redirect/{transaction_id}`

Start the interaction. The first browser to arrive is bound to the transaction: the server stores an
interaction session id and a CSRF token and sets an `httponly` per-transaction session cookie. Later
requests from any other browser are rejected with `403`.

If the user is not authenticated yet, this redirects to the SAML2 SP (`/saml2/sp/authn/{transaction_id}`).
Once authentication is done, the same URL renders the consent screen listing the requested access and the
subject information the client asked for.

**POST** `/interaction/consent/{transaction_id}`

Submit the resource owner's decision from the consent screen. Form fields: `decision` (`approve`, anything
else counts as a denial) and `csrf_token`. Requires the interaction session cookie set by the redirect
endpoint. Approval sets the transaction to `approved`, denial sets it to `denied`; either way the agreed
`finish` method (redirect or push) is triggered.

Continuing a denied transaction fails with `403` and the GNAP error code `user_denied`.

**GET** / **POST** `/interaction/code`

Show and submit the user code for the `user_code` / `user_code_uri` interaction start modes. The GET form carries a
CSRF token in a hidden `csrf_token` field and sets the same token in the `user_code_csrf` cookie. The POST needs
both (form field `user_code` and `csrf_token`, plus the cookie) or it fails with `403`. A valid code
redirects to `/interaction/redirect/{transaction_id}`.

### Health Check

**GET** `/status/healthy`

Returns server health status.

```bash
curl http://localhost:8080/status/healthy
```

## Authentication Flows

### 1. ConfigFlow (Static Configuration)

Pre-configured clients with static credentials and claims.
- Loads client keys and claims from configuration

### 2. CAFlow (Certificate Authority)

Validates client certificates against a trusted CA bundle.

- Loads CA certificates from `ca_certs_path`
- Validates certificate chain and validity period
- Extracts organization ID from certificate (optional)
- Supports revocation checking

### 3. MDQFlow (SAML Metadata Query)

Retrieves and validates certificates from SAML metadata.

- Queries MDQ server for entity metadata
- Validates certificates from SAML metadata

### 4. TLSFEDFlow (TLS Federation)

Uses TLS-FED metadata for certificate validation.

- Loads and validates TLS-FED metadata
- Supports both remote and local metadata sources
- Validates entity issuer certificate from metadata
- Caches metadata with configurable TTL

### 5. InteractionFlow (User Authentication)

Integrates SAML2 SP for user authentication flows.

- Redirects user to SAML IdP
- Processes SAML assertions
- Asks the resource owner to approve or deny the request on a consent screen before the transaction is
  approved — authentication alone is not approval
- Binds the interaction to the browser that started it, so an interaction URL handed to someone else can
  not be used to approve the transaction
- Issues access tokens based on authentication
- Supports discovery service for IdP selection

The consent screen does not name the client: `InteractionFlow` clients are anonymous and `client.display` is
self-asserted (RFC 9635 2.3), so showing it would be misleading.

### 6. TestFlow

For development and testing purposes only. **Do not use in production** — it issues access tokens to anyone
who asks, with no key proof at all.

Enable it in the configuration:

```yaml
auth_flows:
  - TestFlow
```

Or as an environment variable (the value is a JSON list):

```bash
AUTH_FLOWS='["TestFlow"]'
```

Then send a grant request with the `test` proof method and no key material:

```bash
curl -X POST http://localhost:8080/transaction \
  -H "Content-Type: application/json" \
  -d '{
    "access_token": [{
      "flags": ["bearer"],
      "access": [{"type": "example-api", "scope": "example.org"}]
    }],
    "client": {
      "key": {
        "proof": "test"
      }
    }
  }'
```

The response contains a signed access token right away, with `auth_source: test` and `source: test mode` in
the claims. Without the `bearer` flag the token is key-bound, but TestFlow has no key material for the `test` proof, so
such a request is rejected with `invalid_request`. Add the `bearer` flag, or use a real proof method (see
[Key-bound access tokens](#key-bound-access-tokens)).

TestFlow also accepts the real proof methods (`mtls`, `jws`, `jwsd`): if `proof` is anything but `test`, the
proof is verified as usual, only the client key is not looked up in any trust source. This is how the test
suite exercises proof verification without an MDQ server or a CA bundle.

Flows are tried in the order they are configured, and `TestFlow` never rejects a request whose proof verifies
against the key in the request itself, so a configured `TestFlow` short circuits every flow after it. Leave it
out of any deployment that serves real clients.

## Development

### Setup Development Environment

```bash
# Install development dependencies
uv pip sync dev_requirements.txt

# Run tests
make test

# Type checking
make typecheck

# Code formatting
make reformat
```

### Code Quality

The project uses:
- **ruff** for linting and formatting
- **mypy** for static type checking
- **pytest** for testing

### Running Tests

```bash
pytest --log-cli-level DEBUG
```

## Utility Scripts

The `scripts/` directory contains helpful utilities:

- **`gen_jwks.py`**: Generate JWKS keystore
- **`gen_cert.py`**: Generate test certificates
- **`token_info.py`**: Decode and inspect JWT tokens
- **`inspect_tls_fed_metadata.py`**: Inspect TLS-FED metadata
- **`pem2fingerprint_rfc8705.py`**: Get cert#S256 value from pem cert
- **`validate_tls_fed_metadata.py`**: Validate TLS-FED metadata signatures

## Architecture

```
src/auth_server/
├── api.py              # FastAPI application setup
├── flows.py            # Authentication flow implementations
├── config.py           # Configuration management
├── models/             # Pydantic models for GNAP, JOSE, etc.
│   ├── gnap.py        # GNAP protocol models
│   ├── jose.py        # JWK, JWS models
│   └── claims.py      # JWT claims models
├── routers/            # FastAPI route handlers
│   ├── root.py        # Grant request endpoints
│   ├── interaction.py # User interaction and consent endpoints
│   ├── saml2_sp.py    # SAML2 SP endpoints
│   ├── status.py      # Health check endpoints
│   └── templates/     # Consent, user code and result pages (Jinja2)
├── proof/              # Proof verification (mTLS, JWS, etc.)
├── db/                 # Database models and operations
└── tests/              # Test suite
```

## Key-bound access tokens

A grant request without the `bearer` access token flag gets a key-bound access token (RFC 9635 3.2.1). The access
token in the response has no `bearer` flag and no `key` (it is bound to the key of the grant request). Requests with
the `bearer` flag get a bearer token as before. The `durable` flag is not echoed. Set `allow_bearer_tokens` to
`false` to refuse bearer tokens with `invalid_flag`. Access token rotation is not supported.

The binding is in the JWT, so resource servers validate it offline:

- `cnf` (RFC 7800): `{"jwk": <public JWK>}` for `httpsig`, `jws` and `jwsd`, `{"x5t#S256": <thumbprint>}` for `mtls`.
  Only the public part of a key is ever put in the token, the thumbprint is calculated from the client certificate
  (RFC 8705), never copied from the request. Symmetric keys and the `test` proof can not be bound (`invalid_request`).
- `gnap_proof`: the proof method and its parameters, e.g. `{"method": "httpsig", "alg": "ecdsa-p256-sha256"}`.

The resource server has to check proof of possession according to `gnap_proof.method`.
A resource server that requires key binding must reject access tokens that carry no `cnf` and `gnap_proof` claims,
otherwise a bound token is usable as a plain bearer token:

| Method | Check |
| ------ | ----- |
| `httpsig` | signature verified with `cnf.jwk` using the algorithm in `gnap_proof.alg` (the `alg` signature parameter must not be used), and `tag="gnap"`. The token does not carry the key's `kid`, so the resource server uses `cnf.jwk` as the only key and must not select a key by the `keyid` signature parameter (the AS already checked it). It covers `@method`, `@target-uri` and `authorization`, and for a request with a body also `content-digest` (and `content-type` when `proof_httpsig_require_content_type` is set). `Content-Digest` is verified against the raw body using `gnap_proof.content-digest-alg`, otherwise a captured signature can be reused with a modified body. `created` must be recent (the AS allows `proof_httpsig_max_age`) and a signed `nonce` should be accepted only once (the AS can require it with `proof_httpsig_nonce_required`), otherwise a captured request can be replayed for the lifetime of the token |
| `jws` / `jwsd` | signature verified with `cnf.jwk`, and the protected header checked against the request: `htm` is the HTTP method, `uri` is the full request URI including path and query, `created` is recent (the AS allows `proof_jws_max_age`, 5 minutes by default) and not in the future beyond a small clock skew (the AS allows `proof_jws_clock_skew`, 30 seconds by default), and `ath` is `b64url(SHA256(access token))`. The signature also covers the request body (`jws` payload, `jwsd` detached payload). Checking only `ath` and the signature allows a captured request to be replayed against another URI or method. These proofs have no nonce, so a captured request can be replayed unchanged for as long as `created` is accepted |
| `mtls` | RFC 8705 SHA-256 thumbprint of the client certificate equals `cnf["x5t#S256"]` |

### mTLS trust boundary

The auth server is meant to run behind a proxy that terminates TLS and forwards the client certificate in the
`Client-Cert` request header. For `mtls` the `cnf["x5t#S256"]` thumbprint is computed from that header, so the
binding is only as trustworthy as the proxy that sets it.

- The proxy **must** strip any client-supplied `Client-Cert` header and set it only from the verified TLS session.
- Do not expose the auth server directly, and do not let any other path reach it without that header handling.
- A resource server enforcing the `mtls` binding must compare `cnf["x5t#S256"]` with the certificate from its own TLS
  handshake. If the resource server also reads the certificate from a forwarded header, the same stripping rules apply.

## Upgrading: breaking changes for deployed clients

Clients written against an earlier release need to handle the following changes.

### Error response format

The GNAP endpoints return RFC 9635 3.6 error objects. The body `{"detail": "..."}` is now:

```json
{"error": {"code": "invalid_continuation", "description": "permission denied"}}
```

A request that fails validation (malformed or missing fields) now gets `400` with the code `invalid_request`, it used
to get `422`.

### The continuation access token rotates on every poll

A `POST` to the continuation URI while the grant is still pending returns a new token in
`continue.access_token.value`. The client must use the token from the latest response in its next request. A token that
has already been used is rejected with `401` `invalid_continuation` (`404` `invalid_continuation` when posting to
`/continue` without a continuation reference).

### The `bearer` flag decides the type of access token

A grant request without the `bearer` access token flag gets a key-bound token, earlier releases issued a bearer token
for it. Clients that present the token without a key proof have to add `"flags": ["bearer"]` to the access token
request. See [Key-bound access tokens](#key-bound-access-tokens).

### Error code of failed key proofs

A continuation or token management request with a missing or invalid key proof now gets the error code
`invalid_client` (RFC 9635 3.6). The HTTP status codes are unchanged. Errors about the access token itself (missing,
wrong or no longer usable) keep their codes.

| Failed key proof | Before | After |
| ---------------- | ------ | ----- |
| `POST /continue` | `invalid_continuation`, or `invalid_request` for a missing proof on an approved grant | `invalid_client` |
| `DELETE /continue` | `invalid_continuation` | `invalid_client` |
| `DELETE /token/{ref}` | `invalid_request` | `invalid_client` |

The `GNAP` scheme of the `Authorization` header is accepted in any case. With the `httpsig` proof the signature covers
the header exactly as sent, so a proxy that changes its case or spacing breaks the proof.

A proof that is rejected while its signature is verified (for example a bad signature) already returned
`invalid_client`.

### `jws` and `jwsd` proofs dated in the future are rejected

A proof with a `created` more than 30 seconds ahead of the server clock gets `400` `invalid_client`, earlier releases
accepted it. Clients need a synchronized clock, or the deployment can raise `proof_jws_clock_skew`.

## Known Limitations

The following GNAP features are not yet implemented:

- **HTTPSIG** key rotation (`gnap-rotate` signatures) and HMAC algorithms (asymmetric keys only)
- **Multiple access token requests** (array of token requests in a single grant)
- **Client/user by reference**
- Access token **rotation** (`POST /token/{ref}` returns `invalid_rotation`)
- Access token **introspection** (RFC 9767)
- **App** interaction start mode
- Subject **`sub_ids`**

Note: revoking an access token (`DELETE /token/{ref}`) removes AS-side state only — the JWT remains valid to offline validators until it expires.

These features may be added in future releases based on demand and use cases.

## Contributing

Contributions are welcome! Please:

1. Fork the repository
2. Create a feature branch
3. Make your changes with tests
4. Run `make reformat` and `make typecheck`
5. Submit a pull request

## License

This project is licensed under the BSD 2-Clause License. See [LICENSE](LICENSE) file for details.

## Support

- **Documentation**: [https://github.com/sunet/sunet-auth-server](https://github.com/sunet/sunet-auth-server)
- **API Documentation**: [https://auth.sunet.se/docs](https://auth.sunet.se/docs)
- **Issues**: [GitHub Issues](https://github.com/SUNET/sunet-auth-server/issues)

## Acknowledgments

Developed and maintained by [SUNET](https://www.sunet.se/) (Swedish University Computer Network) as part of the eduID identity and access management infrastructure.

## References

- [RFC 9635 - Grant Negotiation and Authorization Protocol (GNAP)](https://datatracker.ietf.org/doc/html/rfc9635)
- [GNAP Working Group](https://datatracker.ietf.org/wg/gnap/about/)
- [TLS-FED](https://github.com/dotse/tls-fed-auth)
- [SAML2 MDQ](https://tools.ietf.org/html/draft-young-md-query)
