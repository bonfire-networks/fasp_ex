# SPDX-License-Identifier: LGPL-3.0-only

defmodule Fasp.Adapter do
  @moduledoc """
  Persistence and instance data the host application provides to the library. The library owns all protocol logic.

  Set the implementation with `config :fasp_ex, adapter: MyApp.FaspAdapter`.

  Keys in a `Fasp.Peer` are the `HTTPSignatures.RFC9421` key tuples, so the adapter serialises them for storage.
  """

  @type role :: :server | :provider

  @doc "The peer whose `local_id` is the given id (the `keyid` of an inbound request), or `nil`."
  @callback get_peer_by_local_id(local_id :: String.t()) :: Fasp.Peer.t() | nil

  @doc "Stores a new peer."
  @callback insert_peer(Fasp.Peer.t()) :: {:ok, Fasp.Peer.t()}

  @doc "Updates a stored peer with the given `Fasp.Peer` fields (capabilities, state, ids, keys)."
  @callback update_peer(Fasp.Peer.t(), attrs :: map()) :: {:ok, Fasp.Peer.t()}

  @doc "Our base URL for the given role."
  @callback base_url(role()) :: String.t()

  @doc "The map served by `GET /provider_info`: name, capabilities, privacy policy, contact."
  @callback provider_info() :: map()

  @doc "Whether to accept a registration request with the given params."
  @callback registration_policy(params :: map()) :: :open | {:manual, url :: String.t()} | :closed

  @doc false
  def impl, do: Application.fetch_env!(:fasp_ex, :adapter)
end
