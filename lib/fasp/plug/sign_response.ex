# SPDX-License-Identifier: LGPL-3.0-only

defmodule Fasp.Plug.SignResponse do
  @moduledoc """
  Signs the response to an authenticated FASP request. Both roles: the provider router uses it, and a client app uses it for the callbacks under its client base URL.

  Run it after `Fasp.Plug.VerifySignature`. When `conn.assigns.fasp_peer` is set, a `register_before_send` callback adds `content-digest` of the response body and a signature over `@status` and `content-digest`, made with the `private_key` of the peer, with `created` and `keyid` = the `remote_id` of the peer. Without a peer, such as the 401 for a failed authentication, the response stays unsigned.
  """

  @behaviour Plug

  import Plug.Conn

  alias Fasp.Signature
  alias HTTPSignatures.ContentDigest

  @impl true
  def init(opts), do: opts

  @impl true
  def call(%{assigns: %{fasp_peer: peer}} = conn, _opts) do
    register_before_send(conn, &sign(&1, peer))
  end

  def call(conn, _opts), do: conn

  defp sign(conn, peer) do
    digest = ContentDigest.build(IO.iodata_to_binary(conn.resp_body || ""))

    {sig_input, sig} = Signature.sign_response(peer.private_key, peer.remote_id, conn.status, digest)

    conn
    |> put_resp_header("content-digest", digest)
    |> put_resp_header("signature-input", sig_input)
    |> put_resp_header("signature", sig)
  end
end
