# FaspEx

Elixir library for Fediverse Auxiliary Service Providers (FASP). A FASP is an external service that a fediverse server (the "client" in this library) uses for extra features such as search or media storage. The client registers with the FASP, then turns on the capabilities it wants, and both sides sign their HTTP messages with RFC 9421 and Ed25519 keys. See the [specification](https://github.com/mastodon/fediverse_auxiliary_service_provider_specifications) and the [registration flow of PR #66](https://github.com/mastodon/fediverse_auxiliary_service_provider_specifications/pull/66).

An app can be a client, a provider (a FASP), or both. In this library "client" means this app uses FASPs, and "provider" means this app is a FASP. Modules are `Fasp.Client.*` (client role), `Fasp.Provider.*` (provider role), and shared ones: `Fasp.Adapter`, `Fasp.Peer`, `Fasp.Keys`, `Fasp.Signature`, `Fasp.SignedRequest`, `Fasp.HTTP` and `Fasp.Plug.*`.

The library owns the protocol. Your app owns storage and instance data, through the `Fasp.Adapter` behaviour. The worked example in this repository is `extensions/bonfire_fasp` in the Bonfire app, an app that does both roles: [lib/adapter.ex](../../extensions/bonfire_fasp/lib/adapter.ex), [lib/web/routes.ex](../../extensions/bonfire_fasp/lib/web/routes.ex), [config/bonfire_fasp.exs](../../config/bonfire_fasp.exs) and [lib/client/client.ex](../../extensions/bonfire_fasp/lib/client/client.ex). It is an example, not a requirement.

## Install

```elixir
def deps do
  [
    {:fasp_ex, path: "forks/fasp_ex"}
  ]
end
```

`fasp_ex` depends on `http_signatures` (RFC 9421), `tesla`, `jason` and `plug`.

## Shared setup

Write a module that implements `Fasp.Adapter` and point the config at it. All six callbacks are required in every role.

```elixir
config :fasp_ex,
  adapter: MyApp.FaspAdapter,
  # optional, defaults to Tesla.Adapter.Httpc
  tesla_adapter: {Tesla.Adapter.Finch, name: MyApp.Finch},
  # optional, extra Tesla middleware for all outgoing requests (for example SSRF protection)
  tesla_middleware: [MyApp.SSRFMiddleware]
```

The adapter and the Tesla settings are read at run time, on every call. `Fasp.HTTP` adds no body encoding or decoding, because digests and signatures cover the exact bytes. In tests, set `tesla_adapter: Tesla.Mock`.

Peers are `%Fasp.Peer{}` structs. A peer is one registration between you and a remote party:

- `role`: our role in that relationship, `:client` (we use a FASP, the peer is the FASP) or `:provider` (we are the FASP, the peer is our client)
- `base_url`: the base URL of the peer
- `local_id`: the id we made for the peer (random from `Fasp.Keys.generate_id/0`, or the id you pass as the `local_id:` option of `Fasp.Client.Registration.register/2`; a provider registration makes its own). The peer signs its requests to us with it as `keyid`.
- `remote_id`: the id the peer made for us. We sign our requests to it with it as `keyid`.
- `private_key`: our Ed25519 key for this peer: `{:ed_pri, :ed25519, public, private}`. A registration makes it with `Fasp.Keys.generate/0`, unless your adapter implements the optional callback `private_key/0` (it returns this tuple, or `nil` to have one generated), eg. to use one key derived from your own secret in every registration instead of storing one for each peer.
- `remote_public_key`: the key of the peer, `{:ed_pub, :ed25519, public}`
- `capabilities`: the enabled capabilities, a list of `%{"id" => id, "version" => version}`
- `state`: `:pending_manual`, `:registered` or `:revoked`

Your adapter stores and loads these, and serialises the key tuples for storage. An app that has both roles has one row per registration and per role. `get_peer_by_local_id(local_id, role)` has to find the right row: it is given the role of the side asking, so one `local_id` may be used by two rows (one of each role), and the plugs also check the `role` of the row they get.

## Client only

Your app uses FASPs. Example: a fediverse server that registers with a search FASP.

### Adapter

| Callback | What a client returns |
| --- | --- |
| `base_url(:client)` | Your base URL for the endpoints a FASP calls on you. It is sent as `baseUrl` when you register. |
| `insert_peer(peer)` | Stores a new peer, returns `{:ok, peer}`. Called on registration (state `:registered`, or `:pending_manual` when a manual sign-up is needed). |
| `update_peer(peer, attrs)` | Applies `attrs` (a map of `Fasp.Peer` fields, for example `capabilities` or `state`) and returns `{:ok, peer}`. Called after a completed registration, a capability change, and a revocation. |
| `get_peer_by_local_id(local_id, role)` | The stored peer of that `role` (`:client` here) or `nil`. You need it to find a `:pending_manual` peer again, and for FASP callbacks. |
| `private_key()` | Optional. Our key for every registration (`{:ed_pri, :ed25519, public, private}`), or `nil`; without the callback a key is generated for each registration. |
| `provider_info()` | Stub, not called in this role. A minimal map is enough. |
| `registration_policy(params, conn)` | Stub, not called in this role. Return `:closed`. |
| `base_url(:provider)` | Stub, not called in this role. Return a placeholder URL. |

`base_url/1` is one callback with a role argument, so the stub is the clause for the role you do not use:

```elixir
defmodule MyApp.FaspAdapter do
  @behaviour Fasp.Adapter

  @impl true
  def base_url(:client), do: MyAppWeb.Endpoint.url() <> "/fasp/client"
  def base_url(:provider), do: MyAppWeb.Endpoint.url() <> "/fasp/provider"

  @impl true
  def provider_info, do: %{"name" => "MyApp", "privacyPolicy" => [], "capabilities" => []}

  @impl true
  def registration_policy(_params, _conn), do: :closed

  # get_peer_by_local_id/2, insert_peer/1 and update_peer/2 read and write your database
end
```

### Calls to make

Register with a FASP by host. `Fasp.Client.Registration.register/2` fetches `https://<host>/.well-known/host-meta.json` (`Fasp.Client.HostMeta.fetch/1`; a URL with a scheme such as `"http://localhost:3000"` also works), makes a keypair and an id, and sends `POST <baseUrl>/registration`:

```elixir
case Fasp.Client.Registration.register("fasp.example.com") do
  {:ok, %Fasp.Peer{state: :registered} = peer} -> peer
  {:manual_required, sign_up_url} -> sign_up_url
  {:error, :closed} -> :the_fasp_does_not_take_registrations
  {:error, {:invalid, errors}} -> errors
  {:error, reason} -> reason
end
```

The other errors are `:unavailable` (503), `:invalid_response`, `{:unexpected_status, status}`, and the errors of the host-meta fetch and the transport.

The manual flow, `{:manual_required, url}`: the FASP wants an administrator to sign up on its own site first. The library stores a `:pending_manual` peer and returns the sign-up `url` with `return_id=<local_id>` added to its query. Send the administrator to that URL. When the FASP sends them back, to `<your base URL>/registration/completion?return_id=<local_id>`, your app has to serve that return page (the library does not mount it; Bonfire serves `GET /fasp/client/registration/completion?return_id=`, see [registration_completion_controller.ex](../../extensions/bonfire_fasp/lib/client/web/registration_completion_controller.ex)). That page loads the pending peer with `get_peer_by_local_id/2` and sends the registration again with the same id and key:

```elixir
%Fasp.Peer{state: :pending_manual} = pending = MyApp.FaspAdapter.get_peer_by_local_id(return_id, :client)

case Fasp.Client.Registration.complete(pending) do
  {:ok, peer} -> peer
  {:manual_required, url} -> url
  {:error, reason} -> reason
end
```

`complete/2` has the same results as `register/2`. A FASP that still wants the sign-up gives `{:manual_required, url}` again and the peer stays pending.

Read what the FASP offers, then turn capabilities on and off:

```elixir
{:ok, info} = Fasp.Client.ProviderInfo.fetch(peer)
# info["name"], info["privacyPolicy"], info["capabilities"], and optionally "signInUrl", "contactEmail", "fediverseAccount"

{:ok, peer} = Fasp.Client.Capabilities.activate(peer, "callback", "1.0")
{:ok, peer} = Fasp.Client.Capabilities.deactivate(peer, "callback", "1.0")
```

`activate/3` and `deactivate/3` store the change through `update_peer/2` only after the FASP answered 204. A 404 gives `{:error, :unknown_capability}`, any other status `{:error, {:unexpected_status, status}}`; nothing is stored on an error.

Show what a capability offers before turning it on. A library that implements a capability provides a module with the `Fasp.Capability` behaviour, which you map to the capability's id in the config (`fasp_ex_media` provides `Fasp.Media.Capability` for `rms`):

```elixir
config :fasp_ex, capabilities: %{"rms" => Fasp.Media.Capability}

{:ok, [content_types: ["image/png"], representations: ["image"]]} = Fasp.Client.Capabilities.details(peer, "rms")
```

`details/2` makes a signed request to the FASP on each call, so cache the answer. A capability with no module, or one whose library is not a dependency, gives `{:error, :unknown_capability}`; a provider that refuses until the capability is on gives its error as it is.

Revoke a registration. `revoke/1` sends `DELETE /registration` once and persists nothing. The spec asks for retries (3 attempts); your app does the retrying, then stores the result with `persist_revocation/1`, so an unreachable FASP cannot keep a registration alive on your side:

```elixir
defp revoke(peer, attempts \\ 3) do
  case Fasp.Client.Registration.revoke(peer) do
    :ok -> Fasp.Client.Registration.persist_revocation(peer)
    {:error, _} when attempts > 1 -> revoke(peer, attempts - 1)
    {:error, _} -> Fasp.Client.Registration.persist_revocation(peer)
  end
end
```

Bonfire does the same in a background job with `max_attempts: 3` ([revoke_worker.ex](../../extensions/bonfire_fasp/lib/client/workers/revoke_worker.ex)).

### The `local_id:` option

`register/2` makes the `local_id` of the new peer (the `faspId` we register with, and the `keyid` the FASP signs its calls to us with) at random. Pass `local_id: id` to register with an id your app already has, eg. the id of a row that represents the server. The id must be unique among the peers of the role `:client`. Registering again with the same `local_id` asks the FASP to take the registration again under that id; whether a FASP accepts that is its own policy (not checked for rms_fasp).

### The `sign:` option

The registration request is not signed by the library: the FASP does not know your key before it, and its own key arrives in the response. If you want to vouch for the request in another way (Bonfire signs it with the HTTP signature of its ActivityPub instance actor, so that a FASP can check who sent it), pass `sign:` to `register/2` and `complete/2`. The function gets `(:post, url, headers, body)`, where `headers` is the list of `{name, value}` tuples that would be sent and `body` the JSON string, and returns the full list of headers to send, so append to the list it got:

```elixir
Fasp.Client.Registration.register("fasp.example.com",
  sign: fn :post, _url, headers, _body ->
    headers ++ [{"x-my-proof", MyApp.Proof.make()}]
  end
)
```

### Callbacks from a FASP

Some capabilities make the FASP call you, under `base_url(:client)`. Mount those routes behind `Fasp.Plug.VerifySignature, role: :client` and `Fasp.Plug.SignResponse`, with a body reader that keeps the raw body (see "What to mount" below). The plug finds the peer through `get_peer_by_local_id(local_id, :client)`, which has to return a `:registered` peer with `role: :client` for the `keyid` of the request, and puts it in `conn.assigns.fasp_peer`. Otherwise it answers 401 with no body.

```elixir
pipeline :fasp_client_api do
  plug Fasp.Plug.VerifySignature, role: :client
  plug Fasp.Plug.SignResponse
end

scope "/fasp/client" do
  pipe_through :fasp_client_api
  # the routes of your capabilities
end
```

The path of `base_url(:client)` has to be the same as the path you mount these routes at. Bonfire pipes its capability routes through the same two plugs, see [routes.ex](../../extensions/bonfire_fasp/lib/web/routes.ex).

## Provider only

Your app is a FASP. Example: a search service that fediverse servers register with.

### Adapter

| Callback | What a provider returns |
| --- | --- |
| `base_url(:provider)` | The base URL of your FASP API, such as `"https://fasp.example.com/fasp/provider"`. It is the `baseUrl` link of `host-meta.json`, and the URL the signature of an inbound request is checked against. |
| `provider_info()` | The map served by `GET /provider_info`: `"name"`, `"privacyPolicy"` (a list of `%{"url" => _, "language" => _}`), `"capabilities"` (a list of `%{"id" => _, "version" => _}`), and optionally `"signInUrl"`, `"contactEmail"`, `"fediverseAccount"`. Capability activation answers 404 for a capability that is not in this map. |
| `registration_policy(params, conn)` | `:open` accepts the registration, `{:manual, url}` answers 403 with `manualRegistration` (the client then sends the administrator to `url`), `:closed` answers 404. |
| `insert_peer(peer)` | Stores the peer made by a registration (`role: :provider`, state `:registered`), returns `{:ok, peer}`. |
| `update_peer(peer, attrs)` | Applies `attrs`, returns `{:ok, peer}`. The router calls it with `%{capabilities: _}` on activation and `%{state: :revoked}` on `DELETE /registration`. |
| `get_peer_by_local_id(local_id, role)` | The stored peer of that `role` (`:provider` here) or `nil`. This is the lookup for every authenticated request: `local_id` is the `keyid`. |
| `private_key()` | Optional. Our key for every registration, or `nil` (a key is generated for each registration). |
| `base_url(:client)` | Not called in this role. Return a placeholder. |

```elixir
@impl true
def base_url(:provider), do: MyAppWeb.Endpoint.url() <> "/fasp/provider"
def base_url(:client), do: MyAppWeb.Endpoint.url() <> "/fasp/client"

@impl true
def provider_info do
  %{
    "name" => "My FASP",
    "privacyPolicy" => [%{"url" => "https://fasp.example.com/privacy", "language" => "en"}],
    "capabilities" => [%{"id" => "callback", "version" => "1.0"}]
  }
end

@impl true
def registration_policy(%{"baseUrl" => "https://" <> _}, _conn), do: :open
def registration_policy(_params, _conn), do: :closed
```

`params` is the JSON body of `POST /registration`: `"baseUrl"`, `"faspId"` and `"publicKey"`, not validated yet when the policy runs. The `conn` is the request itself. The spec leaves the registration request unsigned, so a provider that wants proof of who sends it checks an extra signature on the `conn` here (Bonfire verifies the ActivityPub HTTP signature of the sending instance, see `registration_policy/2` in [adapter.ex](../../extensions/bonfire_fasp/lib/adapter.ex)). `host-meta.json` calls the same callback with `%{}` as params and the conn of its own request, to find out whether to add the `manualRegistration` link, so a policy has to accept empty params.

### What to mount

1. `Fasp.Provider.Router`, with the mount prefix equal to the path of `base_url(:provider)`. The signature of an inbound request covers its full URL, built from `base_url(:provider)` and the request path, so the two have to agree. With `base_url(:provider)` = `"https://fasp.example.com/fasp/provider"`:

   ```elixir
   forward "/fasp/provider", Fasp.Provider.Router
   ```

   The router serves `POST /registration` (unauthenticated), `DELETE /registration`, `GET /provider_info`, and `POST` and `DELETE /capabilities/:id/:version/activation`. Everything except `POST /registration` goes through `Fasp.Plug.VerifySignature, role: :provider` and `Fasp.Plug.SignResponse`.

2. `Fasp.Provider.HostMeta` at the root of the host, outside the base URL:

   ```elixir
   # Phoenix router
   get "/.well-known/host-meta.json", Fasp.Provider.HostMeta, []

   # Plug.Router
   get "/.well-known/host-meta.json", to: Fasp.Provider.HostMeta
   ```

   It answers `{"links": [...]}` with the `https://fasp.dev/ns#baseUrl` link, and the `https://fasp.dev/ns#manualRegistration` link when the policy gives `{:manual, url}`. To serve nothing while your FASP is off, put your own plug in front of it that answers 404.

3. A body reader that keeps the raw body. The router has its own `Plug.Parsers` with `Fasp.Plug.CacheBody` as `:body_reader`, so do not parse these paths earlier. In a Phoenix app, the endpoint parses bodies before the router, so give the endpoint parser the same reader (or assign the raw body to `conn.assigns.fasp_raw_body` yourself):

   ```elixir
   plug Plug.Parsers,
     parsers: [:urlencoded, :multipart, :json],
     json_decoder: Jason,
     body_reader: {Fasp.Plug.CacheBody, :read_body, []}
   ```

   The signature checks the `content-digest` header against the exact bytes received, so a body that was already read and not kept makes every signed request fail with 401.

Read `peer.capabilities` of the authenticated peer to know what a client turned on.

## Both

An app that is a client and a provider implements the full adapter, mounts everything in "Provider only" and calls everything in "Client only". There is nothing else to add:

- `base_url(:client)` and `base_url(:provider)` return two different URLs, with different path prefixes. The plugs rebuild the signed URL from the base URL of their role.
- `get_peer_by_local_id/2` finds the row of the role it is given. The plugs reject a row of the wrong role: a `keyid` of a `role: :client` row is a 401 on a `role: :provider` endpoint and the other way round. The test `test/fasp/both_roles_test.exs` runs two instances that are each client and provider for the other.
- Revoking one relationship leaves the other working.
- `registration_policy/2` and `provider_info/0` are real implementations, and the client calls use the same adapter.

The Bonfire adapter ([lib/adapter.ex](../../extensions/bonfire_fasp/lib/adapter.ex)) stores both kinds in one table with a `role` column and answers `base_url(:client)` and `base_url(:provider)` with `/fasp/client` and `/fasp/provider` under the instance URL. Its router macro ([lib/web/routes.ex](../../extensions/bonfire_fasp/lib/web/routes.ex)) mounts `Fasp.Provider.Router`, `Fasp.Provider.HostMeta` and the `:fasp_client_api` pipeline. The config is in [config/bonfire_fasp.exs](../../config/bonfire_fasp.exs), and the client calls are wrapped in [lib/client/client.ex](../../extensions/bonfire_fasp/lib/client/client.ex).

## Signing

All FASP messages after registration are signed with RFC 9421 (`HTTPSignatures.RFC9421`) and Ed25519 keys, on both requests and responses. `Fasp.Keys` makes the keys, `Fasp.Signature` signs and verifies, `Fasp.Plug.VerifySignature` and `Fasp.Plug.SignResponse` do it for inbound requests, and `Fasp.SignedRequest` does it for outbound ones.

- Request: signature over `@method`, `@target-uri` and `content-digest`, with parameters `created` and `keyid`. The `keyid` is the id the receiver made for the sender (our `remote_id` when we send to a peer, so the receiver finds the row by its `local_id`).
- Response: signature over `@status` and `content-digest`, with `created`. The library signs with `keyid` set to the `remote_id` of the peer, but a verifier never requires `keyid` on a response, because some FASPs leave it out.
- `content-digest` is `sha-256=:<base64>:` of the exact body bytes (`HTTPSignatures.ContentDigest`). It is present on every signed message, also with an empty body.
- `created` has to be within 300 seconds of now, in either direction. It is checked after the signature verified, a missing `created` is rejected, and so is a signature that does not cover all the required components.
- `@target-uri` of an inbound request is built from the scheme and authority of `base_url(role)` plus the request path and query, never from the host header, so a reverse proxy does not break the check.

`Fasp.SignedRequest.request/4` returns `{:ok, %{status: status, body: decoded_json_or_nil}}` for a verified response (any status except 429) and otherwise:

- `{:error, {:rate_limited, seconds}}` for 429, `seconds` from `Retry-After` or `nil`; the response is not verified
- `{:error, {:unsigned_response, status}}` when `content-digest`, `signature-input` or `signature` is missing. The status stays visible, so an unsigned 401 or 503 is diagnosable. A provider answers 401 without a signature when it does not know your key.
- `{:error, :invalid_digest}`, `{:error, :invalid_signature}`, `{:error, :invalid_created}` and `{:error, :invalid_json}`
- the transport error

## Tests

`mix test` runs the suite. `test/support` has an in-memory adapter (`Fasp.TestAdapter`, which can play several instances in one process), a host app that mounts the provider routes (`Fasp.TestHost`) and `Fasp.InProcess`, which connects the client calls to that host through `Tesla.Mock` without a network. They are a good template for testing your own adapter.

## Licence

LGPL-3.0-only.
