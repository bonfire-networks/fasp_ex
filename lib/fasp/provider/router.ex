# SPDX-License-Identifier: LGPL-3.0-only

defmodule Fasp.Provider.Router do
  @moduledoc """
  Provider role: the FASP provider API under the base URL of the provider role (`Fasp.Adapter.base_url(:provider)`).

  Routes, relative to where the router is mounted:
  - `POST /registration`: unauthenticated; `201 {serverId, publicKey}`, `403 {manualRegistration}`, `404` when closed, `422` `application/problem+json` for invalid params (see `Fasp.Provider.Registration.create/2`)
  - `DELETE /registration`: marks the peer `:revoked`, `204`
  - `GET /provider_info`: the map of `Fasp.Adapter.provider_info/0`
  - `POST` and `DELETE /capabilities/:id/:major/activation`: the path names the major version of an offered capability; stores the change on the peer and answers `204`, or `404` when the capability is not in the provider info

  Every route except `POST /registration` is authenticated with `Fasp.Plug.VerifySignature` (`role: :provider`) and its response signed with `Fasp.Plug.SignResponse`.

  Mount it so the full request path starts with the path of `base_url(:provider)`, for example in a Plug or Phoenix router:

      forward "/fasp/provider", Fasp.Provider.Router

  The router parses JSON bodies itself and keeps the raw body for the digest check with `Fasp.Plug.CacheBody`. Do not parse the body of these paths before the router. `host-meta.json` is served separately, see `Fasp.Provider.HostMeta`.
  """

  use Plug.Router

  alias Fasp.Adapter
  alias Fasp.Plug.{SignResponse, VerifySignature}
  alias Fasp.Provider.Registration

  plug :match

  plug Plug.Parsers,
    parsers: [:json],
    pass: ["*/*"],
    json_decoder: Jason,
    body_reader: {Fasp.Plug.CacheBody, :read_body, []}

  plug :dispatch

  post "/registration" do
    case Registration.create(conn.body_params, conn) do
      {:ok, info} ->
        json(conn, 201, info)

      {:manual, url} ->
        json(conn, 403, %{"manualRegistration" => url})

      {:error, :closed} ->
        send_resp(conn, 404, "")

      {:invalid, errors} ->
        problem = %{
          "type" => "https://fasp.dev/ns#validation-error",
          "title" => "Validation failed",
          "status" => 422,
          "errors" => errors
        }

        conn
        |> put_resp_content_type("application/problem+json")
        |> send_resp(422, Jason.encode!(problem))
    end
  end

  delete "/registration" do
    signed(conn, fn conn ->
      {:ok, _} = Adapter.impl().update_peer(conn.assigns.fasp_peer, %{state: :revoked})
      send_resp(conn, 204, "")
    end)
  end

  get "/provider_info" do
    signed(conn, &json(&1, 200, Adapter.impl().provider_info()))
  end

  post "/capabilities/:id/:version/activation" do
    signed(conn, fn conn ->
      change_capability(conn, id, version, &Enum.uniq(&1 ++ [&2]))
    end)
  end

  delete "/capabilities/:id/:version/activation" do
    signed(conn, fn conn ->
      change_capability(conn, id, version, &List.delete(&1, &2))
    end)
  end

  match _ do
    send_resp(conn, 404, "")
  end

  defp signed(conn, fun) do
    conn = VerifySignature.call(conn, VerifySignature.init(role: :provider))

    if conn.halted, do: conn, else: conn |> SignResponse.call([]) |> fun.()
  end

  # the path names the major version of an offered capability ("1" for "1.4"); the peer keeps the offered version
  defp change_capability(conn, id, major, change) do
    offered = Map.get(Adapter.impl().provider_info(), "capabilities", [])

    case Enum.find(offered, &(&1["id"] == id and major_of(&1["version"]) == major)) do
      nil ->
        send_resp(conn, 404, "")

      found ->
        capability = Map.take(found, ["id", "version"])
        peer = conn.assigns.fasp_peer
        {:ok, _} = Adapter.impl().update_peer(peer, %{capabilities: change.(peer.capabilities, capability)})
        send_resp(conn, 204, "")
    end
  end

  defp major_of(version), do: version |> to_string() |> String.split(".") |> hd()

  defp json(conn, status, body) do
    conn
    |> put_resp_content_type("application/json")
    |> send_resp(status, Jason.encode!(body))
  end
end
