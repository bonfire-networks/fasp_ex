# SPDX-License-Identifier: LGPL-3.0-only

defmodule Fasp.Client.CapabilitiesTest do
  # the adapter is one named process
  use ExUnit.Case, async: false

  import Fasp.SignedResponse
  alias Fasp.{Keys, Peer, TestAdapter}
  alias Fasp.Client.Capabilities

  @callback_cap %{"id" => "callback", "version" => "1"}
  @url "https://fasp.example.com/fasp/capabilities/callback/1/activation"

  setup do
    start_supervised!(TestAdapter)
    {:ed_pri, :ed25519, fasp_pub, _} = fasp_key = Keys.generate()

    {:ok, peer} =
      TestAdapter.insert_peer(%Peer{
        role: :client,
        base_url: "https://fasp.example.com/fasp",
        local_id: "our-faspid",
        remote_id: "srv-1",
        private_key: Keys.generate(),
        remote_public_key: {:ed_pub, :ed25519, fasp_pub},
        state: :registered
      })

    %{peer: peer, fasp_key: fasp_key}
  end

  test "activate sends a signed POST and persists the capability after 204", %{
    peer: peer,
    fasp_key: fasp_key
  } do
    test = self()

    Tesla.Mock.mock(fn %{url: @url} = env ->
      send(test, {:request, env})
      signed_response(204, "", fasp_key)
    end)

    assert {:ok, %Peer{capabilities: [@callback_cap]}} = Capabilities.activate(peer, "callback", "1")

    assert_received {:request, env}
    assert env.method == :post
    assert Tesla.get_header(env, "signature-input") =~ ~s(keyid="srv-1")
    assert [%Peer{capabilities: [@callback_cap]}] = TestAdapter.peers()
  end

  test "the path carries the major version only, the peer keeps the full one", %{
    peer: peer,
    fasp_key: fasp_key
  } do
    test = self()

    Tesla.Mock.mock(fn env ->
      send(test, {:url, env.url})
      signed_response(204, "", fasp_key)
    end)

    full = %{"id" => "callback", "version" => "1.4"}

    assert {:ok, %Peer{capabilities: [^full]}} = Capabilities.activate(peer, "callback", "1.4")
    assert_received {:url, @url}

    assert {:ok, %Peer{capabilities: []}} =
             Capabilities.deactivate(%{peer | capabilities: [full]}, "callback", "1.4")

    assert_received {:url, @url}
  end

  test "activating the same capability twice stores it once", %{peer: peer, fasp_key: fasp_key} do
    Tesla.Mock.mock(fn _ -> signed_response(204, "", fasp_key) end)

    {:ok, peer} = Capabilities.activate(peer, "callback", "1")
    {:ok, _} = Capabilities.activate(peer, "callback", "1")

    assert [%Peer{capabilities: [@callback_cap]}] = TestAdapter.peers()
  end

  test "activate with 404 does not persist", %{peer: peer, fasp_key: fasp_key} do
    Tesla.Mock.mock(fn _ -> signed_response(404, "", fasp_key) end)

    assert {:error, :unknown_capability} = Capabilities.activate(peer, "callback", "1")
    assert [%Peer{capabilities: []}] = TestAdapter.peers()
  end

  test "activate with another status does not persist", %{peer: peer, fasp_key: fasp_key} do
    Tesla.Mock.mock(fn _ -> signed_response(500, "", fasp_key) end)

    assert {:error, {:unexpected_status, 500}} = Capabilities.activate(peer, "callback", "1")
    assert [%Peer{capabilities: []}] = TestAdapter.peers()
  end

  test "activate with a network error does not persist", %{peer: peer} do
    Tesla.Mock.mock(fn _ -> {:error, :timeout} end)

    assert {:error, :timeout} = Capabilities.activate(peer, "callback", "1")
    assert [%Peer{capabilities: []}] = TestAdapter.peers()
  end

  test "deactivate sends a signed DELETE and removes the capability after 204", %{
    peer: peer,
    fasp_key: fasp_key
  } do
    {:ok, peer} =
      TestAdapter.update_peer(peer, %{capabilities: [@callback_cap, %{"id" => "other", "version" => "2"}]})

    test = self()

    Tesla.Mock.mock(fn %{url: @url} = env ->
      send(test, {:request, env})
      signed_response(204, "", fasp_key)
    end)

    assert {:ok, %Peer{capabilities: [%{"id" => "other"}]}} = Capabilities.deactivate(peer, "callback", "1")

    assert_received {:request, %{method: :delete}}
    assert [%Peer{capabilities: [%{"id" => "other"}]}] = TestAdapter.peers()
  end

  test "deactivate with a network error keeps the capability", %{peer: peer} do
    {:ok, peer} = TestAdapter.update_peer(peer, %{capabilities: [@callback_cap]})
    Tesla.Mock.mock(fn _ -> {:error, :timeout} end)

    assert {:error, :timeout} = Capabilities.deactivate(peer, "callback", "1")
    assert [%Peer{capabilities: [@callback_cap]}] = TestAdapter.peers()
  end

  describe "details/2" do
    defmodule DetailsCapability do
      @behaviour Fasp.Capability

      @impl true
      def details(%Peer{remote_id: "fails"}), do: {:error, {:unexpected_status, 500}}
      def details(%Peer{} = peer), do: {:ok, [content_types: ["image/png"], peer_remote_id: [peer.remote_id]]}
    end

    setup do
      old = Application.fetch_env(:fasp_ex, :capabilities)

      Application.put_env(:fasp_ex, :capabilities, %{
        "detailed" => DetailsCapability,
        "absent" => Fasp.NoSuchCapabilityModule
      })

      on_exit(fn ->
        case old do
          {:ok, value} -> Application.put_env(:fasp_ex, :capabilities, value)
          :error -> Application.delete_env(:fasp_ex, :capabilities)
        end
      end)
    end

    test "an id with a module gives that module's details, with the peer as given", %{peer: peer} do
      assert {:ok, [content_types: ["image/png"], peer_remote_id: ["srv-1"]]} = Capabilities.details(peer, "detailed")
    end

    test "an id with no module is an unknown capability", %{peer: peer} do
      assert {:error, :unknown_capability} = Capabilities.details(peer, "callback")
    end

    test "an id whose module is not loaded is an unknown capability", %{peer: peer} do
      assert {:error, :unknown_capability} = Capabilities.details(peer, "absent")
    end

    test "no configured map is an unknown capability", %{peer: peer} do
      Application.delete_env(:fasp_ex, :capabilities)
      assert {:error, :unknown_capability} = Capabilities.details(peer, "detailed")
    end

    test "the module's error is returned as it is", %{peer: peer} do
      assert {:error, {:unexpected_status, 500}} = Capabilities.details(%{peer | remote_id: "fails"}, "detailed")
    end
  end

  test "deactivate with 404 keeps the capability", %{peer: peer, fasp_key: fasp_key} do
    {:ok, peer} = TestAdapter.update_peer(peer, %{capabilities: [@callback_cap]})
    Tesla.Mock.mock(fn _ -> signed_response(404, "", fasp_key) end)

    assert {:error, :unknown_capability} = Capabilities.deactivate(peer, "callback", "1")
    assert [%Peer{capabilities: [@callback_cap]}] = TestAdapter.peers()
  end
end
