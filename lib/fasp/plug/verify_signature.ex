# SPDX-License-Identifier: LGPL-3.0-only

defmodule Fasp.Plug.VerifySignature do
  @moduledoc """
  Authenticates an inbound FASP request. Both roles: `role: :provider` is used by `Fasp.Provider.Router`, `role: :client` is for the callbacks a FASP makes under the client base URL.

  Checks, in this order: `content-digest` matches the raw body; the signature covers `@method`, `@target-uri` and `content-digest`; the `keyid` is the `local_id` of a `:registered` peer (`Fasp.Adapter.get_peer_by_local_id/2`, given the `role:` option) whose `role` is the `role:` option; the signature verifies with the `remote_public_key` of that peer; `created` is within 300 seconds of now.

  On success the peer is in `conn.assigns.fasp_peer`. Otherwise the plug answers 401 with no body and halts.

  Options: `role:` (required), `:client` for endpoints a FASP calls on us, `:provider` for endpoints a client calls on us.

  `@target-uri` is built from the scheme and authority of `Fasp.Adapter.base_url(role)` plus the request path and query, never from the host of the connection, so a reverse proxy does not break it. The request path is the full path as the peer sees it, so the base URL must use the same path prefix as the mount point.

  The raw body is read from `conn.assigns.fasp_raw_body`; configure `Fasp.Plug.CacheBody` as the `:body_reader` of `Plug.Parsers` if the body is parsed before this plug runs. When the assign is missing the plug reads the body itself, which only works while nothing consumed it.
  """

  @behaviour Plug

  import Plug.Conn

  alias Fasp.{Adapter, Signature}
  alias HTTPSignatures.{ContentDigest, RFC9421}

  @impl true
  def init(opts) do
    case Keyword.fetch!(opts, :role) do
      role when role in [:client, :provider] -> [role: role]
      other -> raise ArgumentError, "expected `role:` to be :client or :provider, got: #{inspect(other)}"
    end
  end

  @impl true
  def call(conn, role: role) do
    {conn, body} = raw_body(conn)

    case authenticate(conn, body, role) do
      {:ok, peer} -> assign(conn, :fasp_peer, peer)
      :error -> conn |> send_resp(401, "") |> halt()
    end
  end

  defp authenticate(conn, body, role) do
    with [digest] <- get_req_header(conn, "content-digest"),
         true <- ContentDigest.verify(body, digest),
         [sig_input] <- get_req_header(conn, "signature-input"),
         [sig] <- get_req_header(conn, "signature"),
         %{"keyId" => keyid} = signature_map when is_binary(keyid) <- RFC9421.parse(sig_input, sig),
         %Fasp.Peer{role: ^role, state: :registered} = peer <- Adapter.impl().get_peer_by_local_id(keyid, role),
         :ok <-
           Signature.verify(
             signature_map,
             Signature.request_values(conn.method, target_uri(conn, role), digest),
             Signature.request_components(),
             peer.remote_public_key
           ) do
      {:ok, peer}
    else
      _ -> :error
    end
  end

  defp raw_body(%{assigns: %{fasp_raw_body: body}} = conn), do: {conn, body}

  defp raw_body(conn) do
    case read_body(conn) do
      {:ok, body, conn} -> {assign(conn, :fasp_raw_body, body), body}
      _ -> {conn, ""}
    end
  end

  defp target_uri(conn, role) do
    base = URI.parse(Adapter.impl().base_url(role))
    query = if conn.query_string in [nil, ""], do: "", else: "?" <> conn.query_string

    URI.to_string(%URI{scheme: base.scheme, host: base.host, port: base.port}) <> conn.request_path <> query
  end
end
