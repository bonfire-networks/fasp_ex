# SPDX-License-Identifier: LGPL-3.0-only

defmodule Fasp.Provider.RouterTest do
  # the adapter is one named process
  use ExUnit.Case, async: false

  alias Fasp.{Keys, Peer, TestAdapter}
  alias Fasp.Client.{Capabilities, HostMeta, ProviderInfo, Registration}

  @provider :provider
  @callback_capability %{"id" => "callback", "version" => "1.0"}

  setup do
    start_supervised!(TestAdapter)
    Fasp.InProcess.mock([:default, @provider])

    TestAdapter.put(@provider, :provider_info, %{
      "name" => "Media FASP",
      "privacyPolicy" => [],
      "capabilities" => [@callback_capability],
      "signInUrl" => "https://provider.example.com/sign_in"
    })

    :ok
  end

  defp provider_peers, do: TestAdapter.peers(@provider)

  defp raw(method, path, body \\ nil, headers \\ []) do
    {:ok, env} =
      Tesla.request(Fasp.HTTP.client(),
        method: method,
        url: "https://provider.example.com" <> path,
        body: body && Jason.encode!(body),
        headers: [{"content-type", "application/json"} | headers]
      )

    env
  end

  defp registration_body(overrides \\ %{}) do
    Map.merge(
      %{
        "baseUrl" => "https://fedi.example.com/fasp/client",
        "faspId" => "client-side-id",
        "publicKey" => Keys.encode_public_key(Keys.generate())
      },
      overrides
    )
  end

  describe "host-meta.json" do
    test "links the provider base url, no manual link when registration is open" do
      env = raw(:get, "/.well-known/host-meta.json")

      assert env.status == 200
      assert Tesla.get_header(env, "content-type") =~ "application/json"

      assert Jason.decode!(env.body) == %{
               "links" => [
                 %{"rel" => "https://fasp.dev/ns#baseUrl", "href" => "https://provider.example.com/fasp/provider"}
               ]
             }

      assert {:ok, %{base_url: "https://provider.example.com/fasp/provider", manual_registration: nil}} =
               HostMeta.fetch("provider.example.com")
    end

    test "adds the manual registration link when the policy is manual" do
      TestAdapter.put(@provider, :registration_policy, {:manual, "https://provider.example.com/sign_up"})

      assert {:ok, %{manual_registration: "https://provider.example.com/sign_up"}} =
               HostMeta.fetch("provider.example.com")
    end

    test "the policy is asked with empty params and the conn of the host-meta request" do
      test = self()

      TestAdapter.put(@provider, :registration_policy, fn params, conn ->
        send(test, {:policy_args, params, conn})
        :open
      end)

      assert raw(:get, "/.well-known/host-meta.json").status == 200

      assert_received {:policy_args, %{}, %Plug.Conn{request_path: "/.well-known/host-meta.json"}}
    end

    test "no manual link when registration is closed" do
      TestAdapter.put(@provider, :registration_policy, :closed)
      assert {:ok, %{manual_registration: nil}} = HostMeta.fetch("provider.example.com")
    end
  end

  describe "POST /registration" do
    test "open: 201 with serverId and our public key, stores a provider peer" do
      env = raw(:post, "/fasp/provider/registration", registration_body(%{"faspId" => "abc"}))

      assert env.status == 201
      assert %{"serverId" => server_id, "publicKey" => public_key} = Jason.decode!(env.body)

      assert [%Peer{} = peer] = provider_peers()
      assert peer.role == :provider
      assert peer.state == :registered
      assert peer.local_id == server_id
      assert peer.remote_id == "abc"
      assert peer.base_url == "https://fedi.example.com/fasp/client"
      assert Keys.encode_public_key(peer.private_key) == public_key
      assert match?({:ed_pub, :ed25519, _}, peer.remote_public_key)
    end

    test "the adapter's private_key/0 is the key we answer with and the provider peer holds" do
      {:ed_pri, :ed25519, public, _} = ours = Keys.generate()
      TestAdapter.put(@provider, :private_key, ours)

      env = raw(:post, "/fasp/provider/registration", registration_body())

      assert env.status == 201
      assert Jason.decode!(env.body)["publicKey"] == Keys.encode_public_key({:ed_pub, :ed25519, public})
      assert [%Peer{private_key: ^ours}] = provider_peers()
    end

    test "a registered peer from the client of 2.4 stores the key we answered with" do
      assert {:ok, client_peer} = Registration.register("provider.example.com")

      assert [provider_peer] = provider_peers()
      assert client_peer.remote_id == provider_peer.local_id
      assert provider_peer.remote_id == client_peer.local_id
      assert client_peer.remote_public_key == {:ed_pub, :ed25519, elem(provider_peer.private_key, 2)}
      assert provider_peer.remote_public_key == {:ed_pub, :ed25519, elem(client_peer.private_key, 2)}
    end

    test "manual: 403 with the sign-up url, stores nothing" do
      TestAdapter.put(@provider, :registration_policy, {:manual, "https://provider.example.com/sign_up"})
      env = raw(:post, "/fasp/provider/registration", registration_body())

      assert env.status == 403
      assert Jason.decode!(env.body) == %{"manualRegistration" => "https://provider.example.com/sign_up"}
      assert provider_peers() == []

      assert {:manual_required, url} = Registration.register("provider.example.com")
      assert url =~ "https://provider.example.com/sign_up?return_to_server="
    end

    test "closed: 404, stores nothing, even for an invalid body" do
      TestAdapter.put(@provider, :registration_policy, :closed)

      assert raw(:post, "/fasp/provider/registration", registration_body()).status == 404
      assert raw(:post, "/fasp/provider/registration", %{}).status == 404
      assert provider_peers() == []
      assert {:error, :closed} = Registration.register("provider.example.com")
    end

    test "the policy gets the decoded request params and the conn of the request" do
      test = self()

      TestAdapter.put(@provider, :registration_policy, fn params, conn ->
        send(test, {:policy_args, params, conn})
        :open
      end)

      body = registration_body(%{"baseUrl" => "https://other.example.org/fasp"})
      assert raw(:post, "/fasp/provider/registration", body, [{"x-probe", "1"}]).status == 201

      assert_received {:policy_args, ^body, %Plug.Conn{} = conn}
      assert conn.method == "POST"
      assert conn.request_path == "/fasp/provider/registration"
      assert Plug.Conn.get_req_header(conn, "x-probe") == ["1"]
      assert [%Peer{base_url: "https://other.example.org/fasp"}] = provider_peers()
    end

    for {field, value, pointer} <- [
          {"baseUrl", "not a url", "/baseUrl"},
          {"baseUrl", "ftp://x.example.com", "/baseUrl"},
          {"baseUrl", nil, "/baseUrl"},
          {"faspId", "", "/faspId"},
          {"faspId", nil, "/faspId"},
          {"publicKey", "AAAA", "/publicKey"},
          {"publicKey", nil, "/publicKey"}
        ] do
      test "422 problem+json for #{field} = #{inspect(value)}" do
        body =
          registration_body()
          |> Map.put(unquote(field), unquote(value))
          |> Map.reject(fn {_, v} -> is_nil(v) end)

        env = raw(:post, "/fasp/provider/registration", body)

        assert env.status == 422
        assert Tesla.get_header(env, "content-type") =~ "application/problem+json"

        assert %{"type" => "https://fasp.dev/ns#validation-error", "errors" => [error]} = Jason.decode!(env.body)
        assert error["pointer"] == unquote(pointer)
        assert is_binary(error["detail"])
        assert provider_peers() == []
      end
    end

    test "422 lists every invalid field" do
      env = raw(:post, "/fasp/provider/registration", %{})
      assert env.status == 422

      assert %{"errors" => errors} = Jason.decode!(env.body)
      assert Enum.map(errors, & &1["pointer"]) == ["/baseUrl", "/faspId", "/publicKey"]
    end

    test "422 when the policy is manual and the body is invalid" do
      TestAdapter.put(@provider, :registration_policy, {:manual, "https://provider.example.com/sign_up"})
      assert raw(:post, "/fasp/provider/registration", %{}).status == 422
    end

    test "no signature is needed and the response is unsigned" do
      env = raw(:post, "/fasp/provider/registration", registration_body())
      assert env.status == 201
      assert Tesla.get_header(env, "signature") == nil
    end
  end

  describe "signed endpoints" do
    setup do
      {:ok, peer} = Registration.register("provider.example.com")
      %{peer: peer}
    end

    test "GET /provider_info returns the info of the adapter, signed", %{peer: peer} do
      assert {:ok, info} = ProviderInfo.fetch(peer)
      assert info == TestAdapter.as(@provider, &TestAdapter.provider_info/0)
    end

    test "without a signature: 401, unsigned" do
      env = raw(:get, "/fasp/provider/provider_info")
      assert env.status == 401
      assert env.body == ""
      assert Tesla.get_header(env, "signature") == nil
    end

    test "with the client key of another registration: 401", %{peer: peer} do
      assert {:error, {:unsigned_response, 401}} =
               ProviderInfo.fetch(%{peer | private_key: Keys.generate()})

      assert {:error, {:unsigned_response, 401}} = ProviderInfo.fetch(%{peer | remote_id: "unknown"})
    end

    test "activation: 204, persisted on the provider peer, idempotent", %{peer: peer} do
      assert {:ok, %Peer{capabilities: [@callback_capability]}} = Capabilities.activate(peer, "callback", "1.0")
      assert [%Peer{capabilities: [@callback_capability]}] = provider_peers()

      assert {:ok, _} = Capabilities.activate(peer, "callback", "1.0")
      assert [%Peer{capabilities: [@callback_capability]}] = provider_peers()
    end

    test "deactivation: 204, removed from the provider peer", %{peer: peer} do
      {:ok, active} = Capabilities.activate(peer, "callback", "1.0")

      assert {:ok, %Peer{capabilities: []}} = Capabilities.deactivate(active, "callback", "1.0")
      assert [%Peer{capabilities: []}] = provider_peers()
    end

    test "the path names the major version of an offered capability", %{peer: peer} do
      {:ok, _} = Capabilities.activate(peer, "callback", "1.0")

      # the same capability at the major version of its offered version "1.0", signed like the client does
      assert {:ok, %{status: 204}} =
               Fasp.SignedRequest.request(peer, :post, "/capabilities/callback/1/activation", nil)

      # the full version is not a major version
      assert {:ok, %{status: 404}} =
               Fasp.SignedRequest.request(peer, :post, "/capabilities/callback/1.0/activation", nil)

      assert {:ok, %{status: 404}} =
               Fasp.SignedRequest.request(peer, :post, "/capabilities/callback/2/activation", nil)

      assert [%Peer{capabilities: [@callback_capability]}] = provider_peers()
    end

    test "a capability that is not in the provider info: 404, nothing stored", %{peer: peer} do
      assert {:error, :unknown_capability} = Capabilities.activate(peer, "nope", "1.0")
      assert {:error, :unknown_capability} = Capabilities.activate(peer, "callback", "9.9")
      assert {:error, :unknown_capability} = Capabilities.deactivate(peer, "nope", "1.0")
      assert [%Peer{capabilities: []}] = provider_peers()
    end

    test "DELETE /registration: 204, peer revoked, later calls fail", %{peer: peer} do
      assert :ok = Registration.revoke(peer)
      assert [%Peer{state: :revoked}] = provider_peers()

      assert {:error, {:unsigned_response, 401}} = ProviderInfo.fetch(peer)
      assert {:error, {:unsigned_response, 401}} = Registration.revoke(peer)
    end
  end
end
