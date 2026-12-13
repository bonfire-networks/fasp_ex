# SPDX-License-Identifier: LGPL-3.0-only

defmodule Fasp.Adapter do
  @moduledoc """
  Persistence and instance data the host application provides to the library. The library owns all protocol logic.

  Set the implementation with `config :fasp_ex, adapter: MyApp.FaspAdapter`.

  Keys in a `Fasp.Peer` are the `HTTPSignatures.RFC9421` key tuples, so the adapter serialises them for storage.

  All six callbacks are required in every role. An app that has one role only implements the callbacks of the other role as stubs: `base_url/1` for the unused role can return any URL, `provider_info/0` can return a minimal map, and `registration_policy/2` can return `:closed`. See the README for each role.
  """

  @type role :: :client | :provider

  @doc "The peer of that `role` whose `local_id` is the given id (the `keyid` of an inbound request), or `nil`. The role is part of the key: one id can be registered on both sides (a server that is our FASP and also our client), and each is its own peer."
  @callback get_peer_by_local_id(local_id :: String.t(), role()) :: Fasp.Peer.t() | nil

  @doc "Stores a new peer."
  @callback insert_peer(Fasp.Peer.t()) :: {:ok, Fasp.Peer.t()}

  @doc "Updates a stored peer with the given `Fasp.Peer` fields (capabilities, state, ids, keys)."
  @callback update_peer(Fasp.Peer.t(), attrs :: map()) :: {:ok, Fasp.Peer.t()}

  @doc "Optional. Our own Ed25519 key, as `Fasp.Keys.generate/0` makes it (`{:ed_pri, :ed25519, public, private}`), or `nil` to have one generated. Both registrations use it in place of `Fasp.Keys.generate/0`, so an app that derives its key from something it already holds sends that key's public half as `publicKey`; the signing plugs and requests read the key off the stored peer, not from here. Without this callback a key is generated for each registration."
  @callback private_key() :: tuple() | nil

  @optional_callbacks private_key: 0

  @doc false
  def private_key do
    impl = impl()

    with {:module, _} <- Code.ensure_loaded(impl),
         true <- function_exported?(impl, :private_key, 0),
         key when not is_nil(key) <- impl.private_key() do
      key
    else
      _ -> Fasp.Keys.generate()
    end
  end

  @doc "Our base URL for the given role: `:client` for the endpoints a FASP calls on us (and the `baseUrl` we send when registering), `:provider` for the endpoints of our own FASP API (and the `baseUrl` of `host-meta.json`)."
  @callback base_url(role()) :: String.t()

  @doc "Provider role: the map served by `GET /provider_info`: name, capabilities, privacy policy, contact."
  @callback provider_info() :: map()

  @doc "Provider role: whether to accept a registration request with the given params. `conn` is the request (the router passes its own, so the adapter can check a signature on it); `host-meta.json` passes the conn of its request with empty params."
  @callback registration_policy(params :: map(), conn :: Plug.Conn.t()) ::
              :open | {:manual, url :: String.t()} | :closed

  @doc false
  def impl, do: Application.fetch_env!(:fasp_ex, :adapter)
end
