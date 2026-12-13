# SPDX-License-Identifier: LGPL-3.0-only

defmodule Fasp.Plug.VerifySignatureTest do
  # the adapter is one named process
  use ExUnit.Case, async: false

  import Plug.Conn
  alias Fasp.{Keys, Peer, TestAdapter}
  alias Fasp.Plug.VerifySignature

  @url "https://fedi.example.com/fasp/provider/provider_info"
  @body ~s({"hello":"world"})

  setup do
    start_supervised!(TestAdapter)
    # the key the peer signs with, and the key we sign responses with
    {:ed_pri, :ed25519, peer_pub, _} = peer_key = Keys.generate()

    peer = %Peer{
      role: :provider,
      base_url: "https://server.example.org/fasp",
      local_id: "srv-1",
      remote_id: "fasp-1",
      private_key: Keys.generate(),
      remote_public_key: {:ed_pub, :ed25519, peer_pub},
      state: :registered
    }

    {:ok, _} = TestAdapter.insert_peer(peer)
    %{peer: peer, peer_key: peer_key}
  end

  defp run(conn, opts \\ [role: :provider]), do: VerifySignature.call(conn, VerifySignature.init(opts))

  defp assert_unauthorized(conn) do
    assert conn.halted
    assert conn.status == 401
    refute Map.has_key?(conn.assigns, :fasp_peer)
    conn
  end

  describe "the role is passed to the adapter" do
    test "one id registered on both sides is told apart by the role of the route", %{
      peer: provider_peer,
      peer_key: provider_key
    } do
      {:ed_pri, :ed25519, client_pub, _} = client_key = Keys.generate()

      client_peer = %{
        provider_peer
        | role: :client,
          remote_public_key: {:ed_pub, :ed25519, client_pub}
      }

      {:ok, _} = TestAdapter.insert_peer(client_peer)

      assert Fasp.TestSignedRequest.conn(:post, @url, @body, provider_key, "srv-1")
             |> run(role: :provider)
             |> Map.get(:assigns)
             |> Map.get(:fasp_peer) == provider_peer

      assert Fasp.TestSignedRequest.conn(:post, @url, @body, client_key, "srv-1")
             |> run(role: :client)
             |> Map.get(:assigns)
             |> Map.get(:fasp_peer) == client_peer

      Fasp.TestSignedRequest.conn(:post, @url, @body, provider_key, "srv-1")
      |> run(role: :client)
      |> assert_unauthorized()

      Fasp.TestSignedRequest.conn(:post, @url, @body, client_key, "srv-1")
      |> run(role: :provider)
      |> assert_unauthorized()
    end
  end

  describe "a valid request" do
    test "assigns the peer found by keyid", %{peer: peer, peer_key: key} do
      conn = Fasp.TestSignedRequest.conn(:post, @url, @body, key, "srv-1") |> run()

      refute conn.halted
      assert conn.assigns.fasp_peer == peer
    end

    test "a GET without body is accepted (digest of the empty body)", %{peer: peer, peer_key: key} do
      conn = Fasp.TestSignedRequest.conn(:get, @url, "", key, "srv-1") |> run()
      assert conn.assigns.fasp_peer == peer
    end

    test "the target uri comes from the base url of the adapter, not from the connection host", %{
      peer: peer,
      peer_key: key
    } do
      conn =
        Fasp.TestSignedRequest.conn(:post, @url, @body, key, "srv-1",
          conn_url: "http://10.0.0.7:4000/fasp/provider/provider_info"
        )
        |> run()

      assert conn.assigns.fasp_peer == peer
    end

    test "the query is part of the target uri", %{peer: peer, peer_key: key} do
      url = @url <> "?a=1"
      assert Fasp.TestSignedRequest.conn(:get, url, "", key, "srv-1") |> run() |> Map.get(:assigns) |> Map.get(:fasp_peer) == peer

      Fasp.TestSignedRequest.conn(:get, url, "", key, "srv-1", signed_url: @url)
      |> run()
      |> assert_unauthorized()
    end

    test "created 200 seconds ago is accepted", %{peer: peer, peer_key: key} do
      conn =
        Fasp.TestSignedRequest.conn(:post, @url, @body, key, "srv-1", created: System.os_time(:second) - 200)
        |> run()

      assert conn.assigns.fasp_peer == peer
    end

    test "reads the body cached by Fasp.Plug.CacheBody after Plug.Parsers consumed it", %{
      peer: peer,
      peer_key: key
    } do
      conn =
        Fasp.TestSignedRequest.conn(:post, @url, @body, key, "srv-1")
        |> Plug.Parsers.call(
          Plug.Parsers.init(
            parsers: [:json],
            json_decoder: Jason,
            body_reader: {Fasp.Plug.CacheBody, :read_body, []}
          )
        )

      assert conn.body_params == %{"hello" => "world"}
      assert run(conn).assigns.fasp_peer == peer
    end
  end

  describe "a request that fails" do
    test "without content-digest", %{peer_key: key} do
      Fasp.TestSignedRequest.conn(:post, @url, @body, key, "srv-1", digest: false) |> run() |> assert_unauthorized()
    end

    test "with a content-digest that does not match the body", %{peer_key: key} do
      Fasp.TestSignedRequest.conn(:post, @url, @body, key, "srv-1", digest: "sha-256=:AAAA:")
      |> run()
      |> assert_unauthorized()
    end

    test "without signature headers", %{peer_key: key} do
      Fasp.TestSignedRequest.conn(:post, @url, @body, key, "srv-1", sign: false) |> run() |> assert_unauthorized()
    end

    test "when the body was consumed without caching it", %{peer_key: key} do
      conn = Fasp.TestSignedRequest.conn(:post, @url, @body, key, "srv-1")
      {:ok, _body, conn} = read_body(conn)
      conn |> run() |> assert_unauthorized()
    end

    for missing <- ["@method", "@target-uri", "content-digest"] do
      test "when the signature does not cover #{missing}", %{peer_key: key} do
        components = ["@method", "@target-uri", "content-digest"] -- [unquote(missing)]

        Fasp.TestSignedRequest.conn(:post, @url, @body, key, "srv-1", components: components)
        |> run()
        |> assert_unauthorized()
      end
    end

    test "when created is older than 300 seconds", %{peer_key: key} do
      Fasp.TestSignedRequest.conn(:post, @url, @body, key, "srv-1", created: System.os_time(:second) - 301)
      |> run()
      |> assert_unauthorized()
    end

    test "when created is more than 300 seconds ahead", %{peer_key: key} do
      Fasp.TestSignedRequest.conn(:post, @url, @body, key, "srv-1", created: System.os_time(:second) + 301)
      |> run()
      |> assert_unauthorized()
    end

    test "for an unknown keyid", %{peer_key: key} do
      Fasp.TestSignedRequest.conn(:post, @url, @body, key, "nobody") |> run() |> assert_unauthorized()
    end

    for state <- [:pending_manual, :revoked] do
      test "for a #{state} peer", %{peer: peer, peer_key: key} do
        {:ok, _} = TestAdapter.update_peer(peer, %{state: unquote(state)})
        Fasp.TestSignedRequest.conn(:post, @url, @body, key, "srv-1") |> run() |> assert_unauthorized()
      end
    end

    test "for a peer of the other role", %{peer: peer} do
      {:ed_pri, :ed25519, other_pub, _} = other_key = Keys.generate()

      {:ok, _} =
        TestAdapter.insert_peer(%{
          peer
          | role: :client,
            local_id: "cli-1",
            remote_public_key: {:ed_pub, :ed25519, other_pub}
        })

      Fasp.TestSignedRequest.conn(:post, @url, @body, other_key, "cli-1") |> run() |> assert_unauthorized()
      assert Fasp.TestSignedRequest.conn(:post, @url, @body, other_key, "cli-1") |> run(role: :client) |> Map.get(:assigns) |> Map.get(:fasp_peer)
    end

    test "when signed by another key" do
      Fasp.TestSignedRequest.conn(:post, @url, @body, Keys.generate(), "srv-1") |> run() |> assert_unauthorized()
    end

    test "when the method differs from the signed one", %{peer_key: key} do
      Fasp.TestSignedRequest.conn(:post, @url, @body, key, "srv-1", signed_method: :delete)
      |> run()
      |> assert_unauthorized()
    end

    test "when the path differs from the signed one", %{peer_key: key} do
      Fasp.TestSignedRequest.conn(:post, @url, @body, key, "srv-1", signed_url: @url <> "x") |> run() |> assert_unauthorized()
    end
  end

  test "init requires a role" do
    assert_raise KeyError, fn -> VerifySignature.init([]) end
    assert_raise ArgumentError, fn -> VerifySignature.init(role: :other) end
  end
end
