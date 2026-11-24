# SPDX-License-Identifier: LGPL-3.0-only

defmodule Fasp.BothRolesTest do
  # the adapter is one named process
  use ExUnit.Case, async: false

  alias Fasp.{Capabilities, Peer, ProviderInfo, Registration, TestAdapter}
  alias Fasp.Plug.VerifySignature

  @capability %{"id" => "callback", "version" => "1.0"}

  # a and b are each a fediverse server and a FASP, and registered with each other both ways
  setup do
    start_supervised!(TestAdapter)
    Fasp.InProcess.mock([:a, :b])

    for instance <- [:a, :b] do
      TestAdapter.put(instance, :provider_info, %{
        "name" => "FASP #{instance}",
        "privacyPolicy" => [],
        "capabilities" => [@capability]
      })
    end

    {:ok, %Peer{}} = TestAdapter.as(:a, fn -> Registration.register("b.example.com") end)
    {:ok, %Peer{}} = TestAdapter.as(:b, fn -> Registration.register("a.example.com") end)

    %{
      a_server: row(:a, :server),
      a_provider: row(:a, :provider),
      b_server: row(:b, :server),
      b_provider: row(:b, :provider)
    }
  end

  defp row(instance, role) do
    assert [peer] = Enum.filter(TestAdapter.peers(instance), &(&1.role == role))
    peer
  end

  test "each registration leaves one row per role on both instances", ctx do
    assert length(TestAdapter.peers(:a)) == 2
    assert length(TestAdapter.peers(:b)) == 2

    rows = Map.take(ctx, [:a_server, :a_provider, :b_server, :b_provider])
    assert Enum.all?(Map.values(rows), &(&1.state == :registered))

    ids = for {_, peer} <- rows, do: peer.local_id
    assert length(Enum.uniq(ids)) == 4

    # a is the server of the row it holds for b as FASP, and b is the provider of that registration
    assert ctx.a_server.base_url == "https://b.example.com/fasp/provider"
    assert ctx.b_provider.base_url == "https://a.example.com/fasp/server"
    assert ctx.a_server.remote_id == ctx.b_provider.local_id
    assert ctx.a_server.local_id == ctx.b_provider.remote_id

    assert ctx.b_server.base_url == "https://a.example.com/fasp/provider"
    assert ctx.a_provider.base_url == "https://b.example.com/fasp/server"
    assert ctx.b_server.remote_id == ctx.a_provider.local_id
    assert ctx.b_server.local_id == ctx.a_provider.remote_id
  end

  test "a signed call from a to b resolves the provider row of b, not its server row", ctx do
    assert {:ok, %{"name" => "FASP b"}} = TestAdapter.as(:a, fn -> ProviderInfo.fetch(ctx.a_server) end)

    assert {:ok, _} = TestAdapter.as(:a, fn -> Capabilities.activate(ctx.a_server, "callback", "1.0") end)

    assert row(:b, :provider).capabilities == [@capability]
    assert row(:b, :server).capabilities == []
  end

  test "a signed call from b to a resolves the provider row of a, not its server row", ctx do
    assert {:ok, %{"name" => "FASP a"}} = TestAdapter.as(:b, fn -> ProviderInfo.fetch(ctx.b_server) end)

    assert {:ok, _} = TestAdapter.as(:b, fn -> Capabilities.activate(ctx.b_server, "callback", "1.0") end)

    assert row(:a, :provider).capabilities == [@capability]
    assert row(:a, :server).capabilities == []
  end

  test "revoking one relationship leaves the other one working", ctx do
    assert :ok = TestAdapter.as(:a, fn -> Registration.revoke(ctx.a_server) end)

    assert row(:b, :provider).state == :revoked
    assert row(:b, :server).state == :registered
    assert {:error, {:unsigned_response, 401}} = TestAdapter.as(:a, fn -> ProviderInfo.fetch(ctx.a_server) end)
    assert {:ok, _} = TestAdapter.as(:b, fn -> ProviderInfo.fetch(ctx.b_server) end)
  end

  test "a keyid of a server-role row on a provider-role endpoint is rejected", ctx do
    # b's server-role row verifies with the key a gave b as FASP: the provider-role row of a holds its private half
    key = ctx.a_provider.private_key
    server_keyid = ctx.b_server.local_id

    as_b = fn url, role ->
      TestAdapter.as(:b, fn ->
        Fasp.SignedRequest.conn(:get, url, "", key, server_keyid)
        |> VerifySignature.call(VerifySignature.init(role: role))
      end)
    end

    # the same signature is valid where the role matches
    assert as_b.("https://b.example.com/fasp/server/anything", :server).assigns.fasp_peer == ctx.b_server

    conn = as_b.("https://b.example.com/fasp/provider/provider_info", :provider)
    assert conn.halted
    assert conn.status == 401

    # and through the router
    impostor = %{ctx.a_server | remote_id: server_keyid, private_key: key}

    assert {:error, {:unsigned_response, 401}} =
             TestAdapter.as(:a, fn -> ProviderInfo.fetch(impostor) end)
  end

  test "a provider-role keyid on a server-role endpoint is rejected", ctx do
    conn =
      TestAdapter.as(:b, fn ->
        Fasp.SignedRequest.conn(
          :get,
          "https://b.example.com/fasp/server/anything",
          "",
          ctx.a_server.private_key,
          ctx.b_provider.local_id
        )
        |> VerifySignature.call(VerifySignature.init(role: :server))
      end)

    assert conn.halted
    assert conn.status == 401
  end
end
