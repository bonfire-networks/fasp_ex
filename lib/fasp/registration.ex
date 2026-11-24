# SPDX-License-Identifier: LGPL-3.0-only

defmodule Fasp.Registration do
  @moduledoc """
  Registration of this instance with a FASP, as its fediverse server (`role: :server`), and revocation of it.

  Persistence goes through the `Fasp.Adapter`. A peer has one of these states: `:pending_manual` (the FASP asked for a manual sign-up first), `:registered`, `:revoked`.

  The registration request is not signed and its response needs no signature: the FASP does not know our key before it, and its own key arrives in that response.
  """

  alias Fasp.{Adapter, Client, HostMeta, Keys, Peer}

  @doc """
  Registers with the FASP at `host` (a bare host, or a URL with a scheme, as for `Fasp.HostMeta.fetch/1`): reads its host-meta, makes a keypair and an id for it, and sends `POST /registration`.

  - `{:ok, peer}`: registered; the stored peer holds the id the FASP assigned to us (`remote_id`) and its public key
  - `{:manual_required, url}`: the FASP wants a manual sign-up first; `url` is the sign-up URL with `return_to_server=<id>` appended, `id` being the `local_id` of the stored `:pending_manual` peer, to resume with `complete/1`
  - `{:error, :closed}` for 404 and 410, `{:error, :unavailable}` for 503
  - `{:error, {:invalid, errors}}` for 422, `errors` being the list of `%{"detail" => _, "pointer" => _}` of the problem document
  - `{:error, :invalid_response}` for a 201 without a usable `serverId` and `publicKey`
  - `{:error, {:unexpected_status, status}}` for any other status
  - the error of the host-meta fetch or of the transport
  """
  def register(host) do
    with {:ok, %{base_url: base_url}} <- HostMeta.fetch(host) do
      post_registration(%Peer{
        role: :server,
        base_url: base_url,
        local_id: Keys.generate_id(),
        private_key: Keys.generate()
      })
    end
  end

  @doc """
  Sends the registration of a `:pending_manual` peer again, with the same id and key, once the administrator signed up. Same results as `register/1`; a registered peer is updated, not inserted again.
  """
  def complete(%Peer{state: :pending_manual} = peer), do: post_registration(peer)

  @doc """
  Sends `DELETE /registration` once. `:ok` for 204, otherwise `{:error, reason}` (`{:unexpected_status, status}`, or a `Fasp.Client.request/4` error).

  Nothing is persisted: the caller retries, then calls `persist_revocation/1`.
  """
  def revoke(%Peer{} = peer) do
    case Client.request(peer, :delete, "/registration", nil) do
      {:ok, %{status: 204}} -> :ok
      {:ok, %{status: status}} -> {:error, {:unexpected_status, status}}
      {:error, _} = error -> error
    end
  end

  @doc "Stores the peer as revoked."
  def persist_revocation(%Peer{} = peer), do: Adapter.impl().update_peer(peer, %{state: :revoked})

  defp post_registration(%Peer{} = peer) do
    payload = %{
      "baseUrl" => Adapter.impl().base_url(:server),
      "faspId" => peer.local_id,
      "publicKey" => Keys.encode_public_key(peer.private_key)
    }

    with {:ok, env} <-
           Tesla.request(Fasp.HTTP.client(),
             method: :post,
             url: String.trim_trailing(peer.base_url, "/") <> "/registration",
             body: Jason.encode!(payload),
             headers: [{"accept", "application/json"}, {"content-type", "application/json"}]
           ) do
      handle(peer, env)
    end
  end

  defp handle(peer, %Tesla.Env{status: 201} = env) do
    with %{"serverId" => server_id, "publicKey" => key} when is_binary(server_id) and server_id != "" <-
           decode(env.body),
         {:ok, public_key} <- Keys.decode_public_key(key) do
      attrs = %{remote_id: server_id, remote_public_key: public_key, state: :registered}

      case peer.state do
        :pending_manual -> Adapter.impl().update_peer(peer, attrs)
        _ -> Adapter.impl().insert_peer(struct!(peer, attrs))
      end
    else
      _ -> {:error, :invalid_response}
    end
  end

  defp handle(peer, %Tesla.Env{status: 403} = env) do
    case decode(env.body) do
      %{"manualRegistration" => url} when is_binary(url) and url != "" ->
        with {:ok, pending} <- store_pending(peer) do
          {:manual_required, return_url(url, pending.local_id)}
        end

      _ ->
        {:error, {:unexpected_status, 403}}
    end
  end

  defp handle(_peer, %Tesla.Env{status: status}) when status in [404, 410], do: {:error, :closed}
  defp handle(_peer, %Tesla.Env{status: 503}), do: {:error, :unavailable}

  defp handle(_peer, %Tesla.Env{status: 422} = env) do
    case decode(env.body) do
      %{"errors" => errors} when is_list(errors) -> {:error, {:invalid, errors}}
      _ -> {:error, {:invalid, []}}
    end
  end

  defp handle(_peer, %Tesla.Env{status: status}), do: {:error, {:unexpected_status, status}}

  defp store_pending(%Peer{state: :pending_manual} = peer), do: {:ok, peer}
  defp store_pending(peer), do: Adapter.impl().insert_peer(%{peer | state: :pending_manual})

  defp return_url(url, return_id) do
    url
    |> URI.parse()
    |> URI.append_query(URI.encode_query(%{"return_to_server" => return_id}))
    |> URI.to_string()
  end

  defp decode(body) when is_binary(body) do
    case Jason.decode(body) do
      {:ok, decoded} -> decoded
      {:error, _} -> nil
    end
  end

  defp decode(_), do: nil
end
