# SPDX-License-Identifier: LGPL-3.0-only

defmodule Fasp.Client.RegistrationTest do
  # the adapter is one named process
  use ExUnit.Case, async: false

  import Fasp.SignedResponse
  alias Fasp.{Keys, Peer, TestAdapter}
  alias Fasp.Client.Registration

  @host_meta_url "https://fasp.example.com/.well-known/host-meta.json"
  @registration_url "https://fasp.example.com/fasp/registration"

  setup do
    start_supervised!(TestAdapter)
    {:ed_pri, :ed25519, fasp_pub, _} = fasp_key = Keys.generate()
    %{fasp_key: fasp_key, fasp_public_key: Keys.encode_public_key({:ed_pub, :ed25519, fasp_pub})}
  end

  defp host_meta do
    %Tesla.Env{
      status: 200,
      body:
        Jason.encode!(%{
          "links" => [%{"rel" => "https://fasp.dev/ns#baseUrl", "href" => "https://fasp.example.com/fasp"}]
        })
    }
  end

  # host-meta, then the answer to `POST /registration`; the request is sent to the test process
  defp mock_registration(response) do
    test = self()

    Tesla.Mock.mock(fn
      %{url: @host_meta_url} ->
        host_meta()

      %{url: @registration_url, method: :post} = env ->
        send(test, {:registration_request, env})
        response
    end)
  end

  defp json(status, body, headers \\ []),
    do: %Tesla.Env{status: status, body: Jason.encode!(body), headers: headers}

  describe "register/1" do
    test "201 stores a registered peer with the server id and the key of the FASP", %{
      fasp_public_key: fasp_public_key
    } do
      mock_registration(json(201, %{"serverId" => "srv-1", "publicKey" => fasp_public_key}))

      assert {:ok, %Peer{} = peer} = Registration.register("fasp.example.com")

      assert_received {:registration_request, env}
      payload = Jason.decode!(env.body)
      assert payload["baseUrl"] == TestAdapter.base_url(:client)
      assert payload["faspId"] == peer.local_id
      assert payload["publicKey"] == Keys.encode_public_key(peer.private_key)
      assert Tesla.get_header(env, "content-type") == "application/json"

      assert peer.role == :client
      assert peer.base_url == "https://fasp.example.com/fasp"
      assert peer.remote_id == "srv-1"
      assert peer.state == :registered
      assert {:ok, peer.remote_public_key} == Keys.decode_public_key(fasp_public_key)
      assert [^peer] = TestAdapter.peers()
    end

    test "the local_id option is the faspId sent and the local id of the stored peer", %{
      fasp_public_key: fasp_public_key
    } do
      mock_registration(json(201, %{"serverId" => "srv-1", "publicKey" => fasp_public_key}))

      assert {:ok, %Peer{local_id: "chosen-id"}} =
               Registration.register("fasp.example.com", local_id: "chosen-id")

      assert_received {:registration_request, env}
      assert Jason.decode!(env.body)["faspId"] == "chosen-id"
      assert [%Peer{local_id: "chosen-id"}] = TestAdapter.peers()
    end

    test "the adapter's private_key/0 is our key, sent as publicKey and kept on the peer", %{
      fasp_public_key: fasp_public_key
    } do
      {:ed_pri, :ed25519, public, _} = ours = Keys.generate()
      TestAdapter.put(:default, :private_key, ours)
      mock_registration(json(201, %{"serverId" => "srv-1", "publicKey" => fasp_public_key}))

      assert {:ok, %Peer{private_key: ^ours}} = Registration.register("fasp.example.com")

      assert_received {:registration_request, env}
      assert Jason.decode!(env.body)["publicKey"] == Keys.encode_public_key({:ed_pub, :ed25519, public})
    end

    test "an adapter whose private_key/0 gives nil gets a generated key", %{
      fasp_public_key: fasp_public_key
    } do
      TestAdapter.put(:default, :private_key, nil)
      mock_registration(json(201, %{"serverId" => "srv-1", "publicKey" => fasp_public_key}))

      assert {:ok, %Peer{private_key: {:ed_pri, :ed25519, _, _}}} =
               Registration.register("fasp.example.com")
    end

    test "without the local_id option an id is generated", %{fasp_public_key: fasp_public_key} do
      mock_registration(json(201, %{"serverId" => "srv-1", "publicKey" => fasp_public_key}))

      assert {:ok, %Peer{local_id: local_id}} = Registration.register("fasp.example.com")
      assert is_binary(local_id) and local_id != ""
      assert_received {:registration_request, env}
      assert Jason.decode!(env.body)["faspId"] == local_id
    end

    test "the registration request is not signed, the FASP does not know our key yet" do
      mock_registration(json(404, %{}))
      Registration.register("fasp.example.com")

      assert_received {:registration_request, env}
      assert Tesla.get_header(env, "signature") == nil
      assert Tesla.get_header(env, "signature-input") == nil
    end

    test "sign: the function gets method, url, headers and body, and its headers are sent" do
      mock_registration(json(404, %{}))
      test = self()

      sign = fn method, url, headers, body ->
        send(test, {:sign_args, method, url, headers, body})
        headers ++ [{"signature", "sig-value"}, {"date", "some date"}]
      end

      Registration.register("fasp.example.com", sign: sign)

      assert_received {:registration_request, env}
      assert_received {:sign_args, :post, @registration_url, headers, body}
      assert body == env.body
      assert {"content-type", "application/json"} in headers
      assert Tesla.get_header(env, "signature") == "sig-value"
      assert Tesla.get_header(env, "date") == "some date"
      assert Tesla.get_header(env, "content-type") == "application/json"
    end

    test "201 with a key that does not decode is an invalid response and stores nothing" do
      mock_registration(json(201, %{"serverId" => "srv-1", "publicKey" => "nope"}))
      assert {:error, :invalid_response} = Registration.register("fasp.example.com")
      assert [] = TestAdapter.peers()
    end

    test "201 without a server id is an invalid response and stores nothing", %{
      fasp_public_key: fasp_public_key
    } do
      mock_registration(json(201, %{"publicKey" => fasp_public_key}))
      assert {:error, :invalid_response} = Registration.register("fasp.example.com")
      assert [] = TestAdapter.peers()
    end

    test "403 gives the manual registration URL with return_to_server, existing query kept, and stores a pending peer" do
      mock_registration(json(403, %{"manualRegistration" => "https://fasp.example.com/sign-up?plan=free"}))

      assert {:manual_required, url} = Registration.register("fasp.example.com")

      assert %URI{host: "fasp.example.com", path: "/sign-up", query: query} = URI.parse(url)
      assert %{"plan" => "free", "return_to_server" => return_id} = URI.decode_query(query)

      assert [%Peer{} = pending] = TestAdapter.peers()
      assert pending.local_id == return_id
      assert pending.state == :pending_manual
      assert pending.role == :client
      assert pending.base_url == "https://fasp.example.com/fasp"
      assert pending.remote_id == nil
      assert pending.remote_public_key == nil
      assert {:ed_pri, :ed25519, _, _} = pending.private_key
    end

    test "403 without a manual registration URL is an unexpected response" do
      mock_registration(json(403, %{}))
      assert {:error, {:unexpected_status, 403}} = Registration.register("fasp.example.com")
      assert [] = TestAdapter.peers()
    end

    test "404 and 410 mean registration is closed, nothing is stored" do
      for status <- [404, 410] do
        mock_registration(%Tesla.Env{status: status, body: ""})
        assert {:error, :closed} = Registration.register("fasp.example.com")
      end

      assert [] = TestAdapter.peers()
    end

    test "503 means unavailable" do
      mock_registration(%Tesla.Env{status: 503, body: ""})
      assert {:error, :unavailable} = Registration.register("fasp.example.com")
      assert [] = TestAdapter.peers()
    end

    test "422 problem+json gives the validation errors" do
      errors = [
        %{"detail" => "is not a valid URL", "pointer" => "/baseUrl"},
        %{"detail" => "can't be blank", "pointer" => "/faspId"}
      ]

      mock_registration(
        json(
          422,
          %{"type" => "https://fasp.dev/ns#validation-error", "title" => "Validation error", "errors" => errors},
          [{"content-type", "application/problem+json"}]
        )
      )

      assert {:error, {:invalid, ^errors}} = Registration.register("fasp.example.com")
      assert [] = TestAdapter.peers()
    end

    # rms_fasp (fasp_base) answers a base URL that is already registered with an uncaught `ActiveRecord::RecordInvalid`, not with its problem document: status 422 and a Rails page (checked 12 December on its development server, `POST /fasp/registration` twice with the same `baseUrl`)
    test "422 from a Rails debug page gives the exception message" do
      body = """
      <!DOCTYPE html>
      <html lang="en">
      <head><title>Action Controller: Exception caught</title></head>
      <body>
      <header>
        <h1>
          ActiveRecord::RecordInvalid
            in FaspBase::Fasp::RegistrationsController#create
        </h1>
      </header>
      <main role="main" id="container">
        <div class="exception-message">
          <div class="message">Validation failed: Base url has already been taken</div>
        </div>
      </main>
      </body>
      </html>
      """

      mock_registration(%Tesla.Env{
        status: 422,
        body: body,
        headers: [{"content-type", "text/html; charset=UTF-8"}]
      })

      assert {:error, {:invalid, [%{"detail" => "Validation failed: Base url has already been taken"}]}} =
               Registration.register("fasp.example.com")

      assert [] = TestAdapter.peers()
    end

    # the same refusal in production: Rails' static `public/422.html`, which holds no reason
    test "422 from Rails' production error page gives the sentence of the page" do
      body = """
      <!doctype html>
      <html lang="en"><head><title>The change you wanted was rejected (422)</title></head>
      <body class="rails-default-error-page">
        <main>
          <article>
            <p><strong>The change you wanted was rejected.</strong> Maybe you tried to change something you didn't have access to. If you're the application owner check the logs for more information.</p>
          </article>
        </main>
      </body></html>
      """

      mock_registration(%Tesla.Env{
        status: 422,
        body: body,
        headers: [{"content-type", "text/html"}]
      })

      assert {:error, {:invalid, [%{"detail" => "The change you wanted was rejected."}]}} =
               Registration.register("fasp.example.com")
    end

    test "422 with a JSON body that is not a problem document gives its message" do
      mock_registration(json(422, %{"error" => "Base url has already been taken"}))

      assert {:error, {:invalid, [%{"detail" => "Base url has already been taken"}]}} =
               Registration.register("fasp.example.com")
    end

    test "422 with a body that holds no message gives no errors" do
      mock_registration(%Tesla.Env{status: 422, body: "", headers: []})
      assert {:error, {:invalid, []}} = Registration.register("fasp.example.com")
    end

    test "another status is unexpected" do
      mock_registration(%Tesla.Env{status: 500, body: ""})
      assert {:error, {:unexpected_status, 500}} = Registration.register("fasp.example.com")
    end

    test "a transport error is passed on" do
      Tesla.Mock.mock(fn
        %{url: @host_meta_url} -> host_meta()
        %{url: @registration_url} -> {:error, :econnrefused}
      end)

      assert {:error, :econnrefused} = Registration.register("fasp.example.com")
      assert [] = TestAdapter.peers()
    end

    test "a host without host-meta is an error" do
      Tesla.Mock.mock(fn %{url: @host_meta_url} -> %Tesla.Env{status: 404, body: ""} end)
      assert {:error, {:http_status, 404}} = Registration.register("fasp.example.com")
    end
  end

  describe "complete/1" do
    test "retries a pending peer with the same id and key, then stores it as registered", %{
      fasp_public_key: fasp_public_key
    } do
      mock_registration(json(403, %{"manualRegistration" => "https://fasp.example.com/sign-up"}))
      {:manual_required, _url} = Registration.register("fasp.example.com")
      assert_received {:registration_request, first}
      [pending] = TestAdapter.peers()

      mock_registration(json(201, %{"serverId" => "srv-2", "publicKey" => fasp_public_key}))
      assert {:ok, %Peer{} = peer} = Registration.complete(pending)

      assert_received {:registration_request, second}
      assert Jason.decode!(second.body) == Jason.decode!(first.body)

      assert peer.local_id == pending.local_id
      assert peer.private_key == pending.private_key
      assert peer.remote_id == "srv-2"
      assert peer.state == :registered
      assert {:ok, peer.remote_public_key} == Keys.decode_public_key(fasp_public_key)
      assert [^peer] = TestAdapter.peers()
    end

    test "sign: signs the retry too" do
      mock_registration(json(403, %{"manualRegistration" => "https://fasp.example.com/sign-up"}))
      {:manual_required, _} = Registration.register("fasp.example.com")
      assert_received {:registration_request, _first}
      [pending] = TestAdapter.peers()

      Registration.complete(pending, sign: fn :post, _url, headers, _body -> headers ++ [{"signature", "retry-sig"}] end)

      assert_received {:registration_request, second}
      assert Tesla.get_header(second, "signature") == "retry-sig"
    end

    test "403 again keeps the peer pending and gives the URL" do
      mock_registration(json(403, %{"manualRegistration" => "https://fasp.example.com/sign-up"}))
      {:manual_required, _} = Registration.register("fasp.example.com")
      [pending] = TestAdapter.peers()

      assert {:manual_required, url} = Registration.complete(pending)
      assert %{"return_to_server" => id} = url |> URI.parse() |> Map.fetch!(:query) |> URI.decode_query()
      assert id == pending.local_id
      assert [^pending] = TestAdapter.peers()
    end
  end

  describe "revoke/1 and persist_revocation/1" do
    setup %{fasp_key: fasp_key} do
      {:ed_pri, :ed25519, fasp_pub, _} = fasp_key

      peer = %Peer{
        role: :client,
        base_url: "https://fasp.example.com/fasp",
        local_id: "our-faspid",
        remote_id: "srv-1",
        private_key: Keys.generate(),
        remote_public_key: {:ed_pub, :ed25519, fasp_pub},
        state: :registered
      }

      {:ok, peer} = TestAdapter.insert_peer(peer)
      %{peer: peer}
    end

    defp mock_revoke(response) do
      test = self()

      Tesla.Mock.mock(fn %{url: @registration_url, method: :delete} = env ->
        send(test, {:revoke_request, env})
        response
      end)
    end

    test "204 is :ok, as one signed DELETE /registration", %{peer: peer, fasp_key: fasp_key} do
      mock_revoke(signed_response(204, "", fasp_key))

      assert :ok = Registration.revoke(peer)

      assert_received {:revoke_request, env}
      assert Tesla.get_header(env, "signature-input") =~ ~s(keyid="srv-1")
    end

    test "revoke does not persist anything", %{peer: peer, fasp_key: fasp_key} do
      mock_revoke(signed_response(204, "", fasp_key))
      :ok = Registration.revoke(peer)
      assert [%Peer{state: :registered}] = TestAdapter.peers()
    end

    test "another status is an error", %{peer: peer, fasp_key: fasp_key} do
      mock_revoke(signed_response(500, "", fasp_key))
      assert {:error, {:unexpected_status, 500}} = Registration.revoke(peer)
    end

    test "a transport error is passed on", %{peer: peer} do
      mock_revoke({:error, :timeout})
      assert {:error, :timeout} = Registration.revoke(peer)
    end

    test "an unsigned response is an error", %{peer: peer} do
      mock_revoke(%Tesla.Env{status: 503, body: ""})
      assert {:error, {:unsigned_response, 503}} = Registration.revoke(peer)
    end

    test "persist_revocation stores the revoked state", %{peer: peer} do
      assert {:ok, %Peer{state: :revoked}} = Registration.persist_revocation(peer)
      assert [%Peer{state: :revoked}] = TestAdapter.peers()
    end
  end
end
