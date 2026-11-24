# SPDX-License-Identifier: LGPL-3.0-only

defmodule Fasp.Plug.SignResponseTest do
  use ExUnit.Case, async: true

  import Plug.Conn
  alias Fasp.{Keys, Peer}
  alias Fasp.Plug.SignResponse
  alias HTTPSignatures.{ContentDigest, RFC9421}

  defp respond(conn, status, body) do
    conn
    |> SignResponse.call(SignResponse.init([]))
    |> send_resp(status, body)
  end

  test "signs @status and content-digest with the private key of the peer, keyid = remote_id" do
    {:ed_pri, :ed25519, pub, _} = key = Keys.generate()
    peer = %Peer{role: :provider, remote_id: "fasp-1", private_key: key}
    body = ~s({"ok":true})

    conn = Plug.Test.conn(:get, "/") |> assign(:fasp_peer, peer) |> respond(200, body)

    digest = get_resp_header(conn, "content-digest") |> List.first()
    assert digest == ContentDigest.build(body)

    sig_map =
      RFC9421.parse(
        get_resp_header(conn, "signature-input") |> List.first(),
        get_resp_header(conn, "signature") |> List.first()
      )

    assert sig_map["headers"] == ["@status", "content-digest"]
    assert sig_map["keyId"] == "fasp-1"
    assert abs(System.os_time(:second) - sig_map["created"]) <= 5

    assert RFC9421.verify(%{"@status" => "200", "content-digest" => digest}, sig_map, {:ed_pub, :ed25519, pub})
    refute RFC9421.verify(%{"@status" => "404", "content-digest" => digest}, sig_map, {:ed_pub, :ed25519, pub})
  end

  test "signs an empty body and a non-200 status" do
    key = Keys.generate()
    peer = %Peer{role: :provider, remote_id: "fasp-1", private_key: key}

    conn = Plug.Test.conn(:delete, "/") |> assign(:fasp_peer, peer) |> respond(204, "")

    assert get_resp_header(conn, "content-digest") == [ContentDigest.build("")]
    assert [_] = get_resp_header(conn, "signature")
  end

  test "leaves the response unsigned when no peer was authenticated" do
    conn = Plug.Test.conn(:get, "/") |> respond(401, "")

    assert get_resp_header(conn, "content-digest") == []
    assert get_resp_header(conn, "signature") == []
    assert get_resp_header(conn, "signature-input") == []
  end
end
