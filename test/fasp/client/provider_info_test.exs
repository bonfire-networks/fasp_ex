# SPDX-License-Identifier: LGPL-3.0-only

defmodule Fasp.Client.ProviderInfoTest do
  use ExUnit.Case, async: true

  import Fasp.SignedResponse
  alias Fasp.{Keys, Peer}
  alias Fasp.Client.ProviderInfo

  setup do
    {:ed_pri, :ed25519, fasp_pub, _} = fasp_key = Keys.generate()

    peer = %Peer{
      role: :client,
      base_url: "https://fasp.example.com/fasp",
      local_id: "our-faspid",
      remote_id: "srv-1",
      private_key: Keys.generate(),
      remote_public_key: {:ed_pub, :ed25519, fasp_pub},
      state: :registered
    }

    %{peer: peer, fasp_key: fasp_key}
  end

  # the document fasp_ruby serves
  @info %{
    "name" => "Debug FASP",
    "privacyPolicy" => [%{"url" => "https://fasp.example.com/privacy", "language" => "en"}],
    "capabilities" => [%{"id" => "callback", "version" => "1"}],
    "signInUrl" => "https://fasp.example.com/session/new",
    "contactEmail" => "ops@fasp.example.com",
    "fediverseAccount" => "@fasp@fedi.example.com"
  }

  test "fetches the provider info with a signed GET", %{peer: peer, fasp_key: fasp_key} do
    test = self()

    Tesla.Mock.mock(fn env ->
      send(test, {:request, env})
      signed_response(200, Jason.encode!(@info), fasp_key)
    end)

    assert {:ok, @info} = ProviderInfo.fetch(peer)

    assert_received {:request, env}
    assert env.method == :get
    assert env.url == "https://fasp.example.com/fasp/provider_info"
    assert Tesla.get_header(env, "signature-input") =~ ~s(keyid="srv-1")
  end

  test "a status other than 200 is an error", %{peer: peer, fasp_key: fasp_key} do
    Tesla.Mock.mock(fn _ -> signed_response(404, "", fasp_key) end)
    assert {:error, {:unexpected_status, 404}} = ProviderInfo.fetch(peer)
  end

  test "a body that is not a JSON object is an invalid response", %{peer: peer, fasp_key: fasp_key} do
    Tesla.Mock.mock(fn _ -> signed_response(200, "[]", fasp_key) end)
    assert {:error, :invalid_response} = ProviderInfo.fetch(peer)
  end

  test "a network error is passed on", %{peer: peer} do
    Tesla.Mock.mock(fn _ -> {:error, :econnrefused} end)
    assert {:error, :econnrefused} = ProviderInfo.fetch(peer)
  end
end
