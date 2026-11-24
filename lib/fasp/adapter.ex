# SPDX-License-Identifier: LGPL-3.0-only

defmodule Fasp.Adapter do
  @moduledoc """
  Persistence and instance data the host application provides to the library. The library owns all protocol logic.

  Set the implementation with `config :fasp_ex, adapter: MyApp.FaspAdapter`.

  Keys in a `Fasp.Peer` are the `HTTPSignatures.RFC9421` key tuples, so the adapter serialises them for storage.

  All six callbacks are required in every role. An app that has one role only implements the callbacks of the other role as stubs: `base_url/1` for the unused role can return any URL, `provider_info/0` can return a minimal map, and `registration_policy/2` can return `:closed`. See the README for each role.
  """

  @type role :: :client | :provider

  @doc "The peer whose `local_id` is the given id (the `keyid` of an inbound request), or `nil`."
  @callback get_peer_by_local_id(local_id :: String.t()) :: Fasp.Peer.t() | nil

  @doc "Stores a new peer."
  @callback insert_peer(Fasp.Peer.t()) :: {:ok, Fasp.Peer.t()}

  @doc "Updates a stored peer with the given `Fasp.Peer` fields (capabilities, state, ids, keys)."
  @callback update_peer(Fasp.Peer.t(), attrs :: map()) :: {:ok, Fasp.Peer.t()}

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
