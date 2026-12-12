# SPDX-License-Identifier: LGPL-3.0-only

defmodule Fasp.SignedRequestTest do
  use ExUnit.Case, async: true

  alias Fasp.{Keys, Peer, SignedRequest}
  import Fasp.SignedResponse
  alias HTTPSignatures.ContentDigest

  setup do
    our_key = Keys.generate()
    their_key = Keys.generate()
    {:ed_pri, :ed25519, their_pub, _} = their_key

    peer = %Peer{
      role: :client,
      base_url: "https://fasp.example.com/api",
      local_id: "our-faspid",
      remote_id: "assigned-server-id",
      private_key: our_key,
      remote_public_key: {:ed_pub, :ed25519, their_pub}
    }

    %{peer: peer, our_key: our_key, their_key: their_key}
  end

  defp mock_capture(response) do
    test = self()

    Tesla.Mock.mock(fn env ->
      send(test, {:request, env})
      response
    end)
  end

  defp header(env, name), do: Tesla.get_header(env, name)

  test "signs a request over method, target URI and content-digest, keyid is the id the peer assigned",
       %{peer: peer} do
    mock_capture(signed_response(200, "{}", Keys.generate()))

    SignedRequest.request(peer, :post, "/capabilities/callback/1/activation", %{"a" => 1})

    assert_received {:request, env}
    assert env.method == :post
    assert env.url == "https://fasp.example.com/api/capabilities/callback/1/activation"
    assert env.body == ~s({"a":1})
    assert header(env, "content-type") == "application/json"

    digest = header(env, "content-digest")
    assert digest == ContentDigest.build(env.body)

    assert [_, created] =
             Regex.run(
               ~r/^sig1=\("@method" "@target-uri" "content-digest"\);created=(\d+);keyid="assigned-server-id"$/,
               header(env, "signature-input")
             )

    assert [_, sig_b64] = Regex.run(~r/^sig1=:([A-Za-z0-9+\/=]+):$/, header(env, "signature"))

    # the base as RFC 9421 section 2.5 defines it, written out by hand, and verified with the public key
    expected_base =
      """
      "@method": POST
      "@target-uri": https://fasp.example.com/api/capabilities/callback/1/activation
      "content-digest": #{digest}
      "@signature-params": ("@method" "@target-uri" "content-digest");created=#{created};keyid="assigned-server-id"\
      """

    {:ed_pri, :ed25519, pub, _} = peer.private_key

    assert :public_key.verify(
             expected_base,
             :none,
             Base.decode64!(sig_b64),
             {:ed_pub, :ed25519, pub}
           )
  end

  test "extra headers are sent and signed with the rest, and without them the components are as before", %{peer: peer} do
    mock_capture(signed_response(200, "{}", Keys.generate()))

    SignedRequest.request(peer, :delete, "/rms/v0/media/1", nil, [{"RMS-Delete-Reason", ~s(deleted "gone")}])

    assert_received {:request, env}
    assert header(env, "rms-delete-reason") == ~s(deleted "gone")
    digest = header(env, "content-digest")

    assert [_, created] =
             Regex.run(
               ~r/^sig1=\("@method" "@target-uri" "content-digest" "rms-delete-reason"\);created=(\d+);keyid="assigned-server-id"$/,
               header(env, "signature-input")
             )

    assert [_, sig_b64] = Regex.run(~r/^sig1=:([A-Za-z0-9+\/=]+):$/, header(env, "signature"))

    expected_base =
      """
      "@method": DELETE
      "@target-uri": https://fasp.example.com/api/rms/v0/media/1
      "content-digest": #{digest}
      "rms-delete-reason": deleted "gone"
      "@signature-params": ("@method" "@target-uri" "content-digest" "rms-delete-reason");created=#{created};keyid="assigned-server-id"\
      """

    {:ed_pri, :ed25519, pub, _} = peer.private_key
    assert :public_key.verify(expected_base, :none, Base.decode64!(sig_b64), {:ed_pub, :ed25519, pub})

    SignedRequest.request(peer, :get, "/x", nil, [])
    assert_received {:request, env}
    assert header(env, "signature-input") =~ ~r/^sig1=\("@method" "@target-uri" "content-digest"\);/
  end

  test "a GET without body still carries the digest of the empty body, and a query is part of the target URI",
       %{peer: peer} do
    mock_capture(signed_response(200, "{}", Keys.generate()))

    SignedRequest.request(peer, :get, "/provider_info?cursor=1", nil)

    assert_received {:request, env}
    assert env.url == "https://fasp.example.com/api/provider_info?cursor=1"
    assert header(env, "content-digest") == ContentDigest.build("")

    assert [_, created] = Regex.run(~r/created=(\d+)/, header(env, "signature-input"))
    assert [_, sig_b64] = Regex.run(~r/^sig1=:(.+):$/, header(env, "signature"))

    expected_base =
      """
      "@method": GET
      "@target-uri": https://fasp.example.com/api/provider_info?cursor=1
      "content-digest": #{ContentDigest.build("")}
      "@signature-params": ("@method" "@target-uri" "content-digest");created=#{created};keyid="assigned-server-id"\
      """

    {:ed_pri, :ed25519, pub, _} = peer.private_key
    assert :public_key.verify(expected_base, :none, Base.decode64!(sig_b64), {:ed_pub, :ed25519, pub})
  end

  test "a port other than the default is part of the signed authority", %{peer: peer} do
    mock_capture(signed_response(200, "{}", Keys.generate()))

    SignedRequest.request(%{peer | base_url: "http://localhost:3000"}, :get, "/provider_info", nil)

    assert_received {:request, env}
    assert env.url == "http://localhost:3000/provider_info"
    assert [_, sig_b64] = Regex.run(~r/^sig1=:(.+):$/, header(env, "signature"))
    assert [_, created] = Regex.run(~r/created=(\d+)/, header(env, "signature-input"))

    expected_base =
      """
      "@method": GET
      "@target-uri": http://localhost:3000/provider_info
      "content-digest": #{ContentDigest.build("")}
      "@signature-params": ("@method" "@target-uri" "content-digest");created=#{created};keyid="assigned-server-id"\
      """

    {:ed_pri, :ed25519, pub, _} = peer.private_key
    assert :public_key.verify(expected_base, :none, Base.decode64!(sig_b64), {:ed_pub, :ed25519, pub})
  end

  test "returns the status and decoded body of a response signed by the peer", %{
    peer: peer,
    their_key: their_key
  } do
    Tesla.Mock.mock(fn _ -> signed_response(200, ~s({"capabilities":[]}), their_key) end)

    assert {:ok, %{status: 200, body: %{"capabilities" => []}}} =
             SignedRequest.request(peer, :get, "/provider_info", nil)
  end

  test "a signed response with an empty body has a nil body", %{peer: peer, their_key: their_key} do
    Tesla.Mock.mock(fn _ -> signed_response(204, "", their_key) end)

    assert {:ok, %{status: 204, body: nil}} =
             SignedRequest.request(peer, :delete, "/capabilities/callback/1/activation", nil)
  end

  test "a body that does not match its content-digest is an error", %{
    peer: peer,
    their_key: their_key
  } do
    Tesla.Mock.mock(fn _ ->
      %{signed_response(200, ~s({"ok":true}), their_key) | body: ~s({"ok":false})}
    end)

    assert {:error, :invalid_digest} = SignedRequest.request(peer, :get, "/provider_info", nil)
  end

  test "a body and digest both rewritten after signing is an error", %{
    peer: peer,
    their_key: their_key
  } do
    rewritten = ~s({"ok":false})

    Tesla.Mock.mock(fn _ ->
      %{
        signed_response(200, ~s({"ok":true}), their_key, digest: ContentDigest.build(rewritten))
        | body: rewritten
      }
    end)

    assert {:error, :invalid_signature} = SignedRequest.request(peer, :get, "/provider_info", nil)
  end

  test "a response signed with another key is an error", %{peer: peer} do
    Tesla.Mock.mock(fn _ -> signed_response(200, "{}", Keys.generate()) end)
    assert {:error, :invalid_signature} = SignedRequest.request(peer, :get, "/provider_info", nil)
  end

  test "a response whose status was altered after signing is an error", %{
    peer: peer,
    their_key: their_key
  } do
    Tesla.Mock.mock(fn _ -> signed_response(200, "{}", their_key, signed_status: 404) end)
    assert {:error, :invalid_signature} = SignedRequest.request(peer, :get, "/provider_info", nil)
  end

  test "a signature that does not cover the status and the digest is an error", %{
    peer: peer,
    their_key: their_key
  } do
    Tesla.Mock.mock(fn _ -> signed_response(200, "{}", their_key, components: ["content-digest"]) end)
    assert {:error, :invalid_signature} = SignedRequest.request(peer, :get, "/provider_info", nil)
  end

  test "an unsigned response is an error that carries the status", %{peer: peer} do
    Tesla.Mock.mock(fn _ -> %Tesla.Env{status: 200, body: "{}", headers: []} end)
    assert {:error, {:unsigned_response, 200}} = SignedRequest.request(peer, :get, "/provider_info", nil)
  end

  test "an unsigned 401 is reported with its status", %{peer: peer} do
    Tesla.Mock.mock(fn _ -> %Tesla.Env{status: 401, body: "", headers: []} end)
    assert {:error, {:unsigned_response, 401}} = SignedRequest.request(peer, :get, "/provider_info", nil)
  end

  test "a response with a digest but no signature is an error", %{peer: peer} do
    Tesla.Mock.mock(fn _ ->
      %Tesla.Env{status: 200, body: "{}", headers: [{"content-digest", ContentDigest.build("{}")}]}
    end)

    assert {:error, {:unsigned_response, 200}} = SignedRequest.request(peer, :get, "/provider_info", nil)
  end

  test "a response signed without keyid is accepted", %{peer: peer, their_key: their_key} do
    Tesla.Mock.mock(fn _ -> signed_response(200, "{}", their_key, keyid: nil) end)
    assert {:ok, %{status: 200}} = SignedRequest.request(peer, :get, "/provider_info", nil)
  end

  test "a response signed more than 300 seconds ago is an error", %{peer: peer, their_key: their_key} do
    stale = System.os_time(:second) - 301
    Tesla.Mock.mock(fn _ -> signed_response(200, "{}", their_key, created: stale) end)
    assert {:error, :invalid_created} = SignedRequest.request(peer, :get, "/provider_info", nil)
  end

  test "a response signed more than 300 seconds in the future is an error", %{
    peer: peer,
    their_key: their_key
  } do
    future = System.os_time(:second) + 301
    Tesla.Mock.mock(fn _ -> signed_response(200, "{}", their_key, created: future) end)
    assert {:error, :invalid_created} = SignedRequest.request(peer, :get, "/provider_info", nil)
  end

  test "a response signed 200 seconds ago is accepted", %{peer: peer, their_key: their_key} do
    Tesla.Mock.mock(fn _ ->
      signed_response(200, "{}", their_key, created: System.os_time(:second) - 200)
    end)

    assert {:ok, %{status: 200}} = SignedRequest.request(peer, :get, "/provider_info", nil)
  end

  test "a response signature without created is an error", %{peer: peer, their_key: their_key} do
    Tesla.Mock.mock(fn _ -> signed_response(200, "{}", their_key, created: nil) end)
    assert {:error, :invalid_created} = SignedRequest.request(peer, :get, "/provider_info", nil)
  end

  test "429 with Retry-After gives the seconds to wait", %{peer: peer} do
    Tesla.Mock.mock(fn _ -> %Tesla.Env{status: 429, body: "", headers: [{"retry-after", "30"}]} end)
    assert {:error, {:rate_limited, 30}} = SignedRequest.request(peer, :get, "/provider_info", nil)
  end

  test "a transport error is passed on", %{peer: peer} do
    Tesla.Mock.mock(fn _ -> {:error, :econnrefused} end)
    assert {:error, :econnrefused} = SignedRequest.request(peer, :get, "/provider_info", nil)
  end
end
