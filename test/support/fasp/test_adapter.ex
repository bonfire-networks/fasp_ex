# SPDX-License-Identifier: LGPL-3.0-only

defmodule Fasp.TestAdapter do
  @moduledoc """
  In-memory `Fasp.Adapter` for tests. Start it with `start_supervised!(Fasp.TestAdapter)`.

  It holds the data of several instances. The instance a callback acts for is the one set in the process by `as/2` (`:default` otherwise), so one process can play both sides of a conversation. Peers are kept per instance, keyed by role and `local_id`.

  The base URLs of `:default` are on `fedi.example.com`, those of any other instance `name` on `name.example.com`, with the paths `/fasp/client` and `/fasp/provider`. `put/3` sets the `:provider_info` or `:registration_policy` of an instance.
  """

  @behaviour Fasp.Adapter

  use Agent

  @key :fasp_test_adapter_instance

  def start_link(_opts), do: Agent.start_link(fn -> %{peers: %{}, settings: %{}} end, name: __MODULE__)

  @doc "Runs `fun` as the given instance."
  def as(instance, fun) do
    previous = Process.put(@key, instance)

    try do
      fun.()
    after
      if previous, do: Process.put(@key, previous), else: Process.delete(@key)
    end
  end

  @doc "The host name of an instance."
  def host(:default), do: "fedi.example.com"
  def host(instance), do: "#{instance}.example.com"

  @doc "Sets `:provider_info` (a map) or `:registration_policy` (the return value of the callback, or a function of the params and the conn returning it) for an instance."
  def put(instance, key, value) when key in [:provider_info, :registration_policy, :private_key] do
    Agent.update(__MODULE__, &put_in(&1.settings[{instance, key}], value))
  end

  @doc "All peers stored for an instance."
  def peers(instance \\ :default) do
    Agent.get(__MODULE__, fn state ->
      for {{^instance, _role, _id}, peer} <- state.peers, do: peer
    end)
  end

  @impl true
  def get_peer_by_local_id(local_id, role) do
    key = {instance(), role, local_id}
    Agent.get(__MODULE__, &Map.get(&1.peers, key))
  end

  @impl true
  def insert_peer(%Fasp.Peer{} = peer) do
    key = {instance(), peer.role, peer.local_id}
    Agent.update(__MODULE__, &put_in(&1.peers[key], peer))
    {:ok, peer}
  end

  @impl true
  def update_peer(%Fasp.Peer{} = peer, attrs) do
    updated = struct!(peer, attrs)
    key = {instance(), updated.role, updated.local_id}
    Agent.update(__MODULE__, &put_in(&1.peers[key], updated))
    {:ok, updated}
  end

  @impl true
  def base_url(role) when role in [:client, :provider],
    do: "https://#{host(instance())}/fasp/#{role}"

  @impl true
  def private_key, do: setting(:private_key, nil)

  @impl true
  def provider_info, do: setting(:provider_info, %{"name" => "Test", "privacyPolicy" => [], "capabilities" => []})

  @impl true
  def registration_policy(params, conn) do
    case setting(:registration_policy, :open) do
      policy when is_function(policy, 2) -> policy.(params, conn)
      policy -> policy
    end
  end

  defp instance, do: Process.get(@key, :default)

  defp setting(key, default) do
    key = {instance(), key}
    Agent.get(__MODULE__, &Map.get(&1.settings, key, default))
  end
end
