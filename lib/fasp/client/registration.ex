# SPDX-License-Identifier: LGPL-3.0-only

defmodule Fasp.Client.Registration do
  @moduledoc """
  Registration of this instance with a FASP, as its client (`role: :client`), and revocation of it.

  Persistence goes through the `Fasp.Adapter`. A peer has one of these states: `:pending_manual` (the FASP asked for a manual sign-up first), `:registered`, `:revoked`.

  The registration request is not signed by default and its response needs no signature: the FASP does not know our key before it, and its own key arrives in that response. A host application that wants to vouch for the request in another way (for example with the HTTP signature of its ActivityPub actor) passes `sign: fun`, where `fun.(method, url, headers, body)` gets the request as `:post`, the URL, the list of `{name, value}` headers and the JSON body, and returns the list of headers to send.
  """

  alias Fasp.{Adapter, Keys, Peer, SignedRequest}
  alias Fasp.Client.HostMeta

  @doc """
  Registers with the FASP at `host` (a bare host, or a URL with a scheme, as for `Fasp.Client.HostMeta.fetch/1`): reads its host-meta, makes a keypair and an id for it, and sends `POST /registration`.

  - `{:ok, peer}`: registered; the stored peer holds the id the FASP assigned to us (`remote_id`) and its public key
  - `{:manual_required, url}`: the FASP wants a manual sign-up first; `url` is the sign-up URL with `return_id=<id>` appended, `id` being the `local_id` of the stored `:pending_manual` peer, to resume with `complete/2`. The FASP sends the admin back to `<our base URL>/registration/completion?return_id=<id>`, which the app serves. Limits: the parameter and the path follow the FASP registration revamp proposal (spec PR #66), not the merged v0.1 spec, which has no return parameter; a FASP built on an older fasp_base reads `return_to_server` and returns to `/registration_completion`, so it does not send the admin back
  - `{:error, :closed}` for 404 and 410, `{:error, :unavailable}` for 503
  - `{:error, {:invalid, errors}}` for 422, `errors` being the list of `%{"detail" => _, "pointer" => _}` of the problem document. When the body is not a problem document, `errors` holds at most one `%{"detail" => message}` read from it, else it is `[]`: the `error`, `message`, `detail` or `title` string of a JSON object, or the message of a Rails error page (the `message` div of its development page, the first `strong` of its production `422.html`). rms_fasp answers a base URL it already has with such a page, not a problem document (its own `ProblemDetails` is only used for a failed validation). Limits: no other HTML is read, and the production page of Rails holds no reason, only its generic sentence.
  - `{:error, :invalid_response}` for a 201 without a usable `serverId` and `publicKey`
  - `{:error, {:unexpected_status, status}}` for any other status
  - the error of the host-meta fetch or of the transport

  Options: `:sign`, see the module doc; `:local_id`, the id to register with (the `faspId` sent, and the `local_id` of the stored peer) instead of a generated one. Limits: it is used as given, the FASP may refuse an id it already holds; to register again with the same id, an adapter must replace the stored peer in `insert_peer/1`. Without it a random id is generated, so every call is a new peer.
  """
  def register(host, opts \\ []) do
    with {:ok, %{base_url: base_url}} <- HostMeta.fetch(host) do
      post_registration(
        %Peer{
          role: :client,
          base_url: base_url,
          local_id: opts[:local_id] || Keys.generate_id(),
          private_key: Adapter.private_key()
        },
        opts
      )
    end
  end

  @doc """
  Sends the registration of a `:pending_manual` peer again, with the same id and key, once the administrator signed up. Same results and options as `register/2`; a registered peer is updated, not inserted again.
  """
  def complete(%Peer{state: :pending_manual} = peer, opts \\ []), do: post_registration(peer, opts)

  @doc """
  Sends `DELETE /registration` once. `:ok` for 204, otherwise `{:error, reason}` (`{:unexpected_status, status}`, or a `Fasp.SignedRequest.request/4` error).

  Nothing is persisted: the caller retries, then calls `persist_revocation/1`.
  """
  def revoke(%Peer{} = peer) do
    case SignedRequest.request(peer, :delete, "/registration", nil) do
      {:ok, %{status: 204}} -> :ok
      {:ok, %{status: status}} -> {:error, {:unexpected_status, status}}
      {:error, _} = error -> error
    end
  end

  @doc "Stores the peer as revoked."
  def persist_revocation(%Peer{} = peer), do: Adapter.impl().update_peer(peer, %{state: :revoked})

  defp post_registration(%Peer{} = peer, opts) do
    payload = %{
      "baseUrl" => Adapter.impl().base_url(:client),
      "faspId" => peer.local_id,
      "publicKey" => Keys.encode_public_key(peer.private_key)
    }

    url = String.trim_trailing(peer.base_url, "/") <> "/registration"
    body = Jason.encode!(payload)
    headers = [{"accept", "application/json"}, {"content-type", "application/json"}]

    headers =
      case opts[:sign] do
        nil -> headers
        sign -> sign.(:post, url, headers, body)
      end

    with {:ok, env} <-
           Tesla.request(Fasp.HTTP.client(), method: :post, url: url, body: body, headers: headers) do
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
      decoded -> {:error, {:invalid, refusal_details(decoded, env.body)}}
    end
  end

  defp handle(_peer, %Tesla.Env{status: status}), do: {:error, {:unexpected_status, status}}


  defp refusal_details(%{} = decoded, _body) do
    decoded
    |> Map.take(["error", "message", "detail", "title"])
    |> Map.values()
    |> Enum.find(&(is_binary(&1) and &1 != ""))
    |> detail_list()
  end

  defp refusal_details(_decoded, body) when is_binary(body) do
    (html_text(body, ~r/<div class="message">(.*?)<\/div>/s) ||
       html_text(body, ~r/<strong>(.*?)<\/strong>/s))
    |> detail_list()
  end

  defp refusal_details(_decoded, _body), do: []

  defp detail_list(nil), do: []
  defp detail_list(text), do: [%{"detail" => text}]

  defp html_text(body, regex) do
    with [_, inner] <- Regex.run(regex, body),
         text when text != "" <- inner |> String.replace(~r/<[^>]*>/, "") |> String.trim() do
      text
    else
      _ -> nil
    end
  end

  defp store_pending(%Peer{state: :pending_manual} = peer), do: {:ok, peer}

  defp store_pending(peer), do: Adapter.impl().insert_peer(%{peer | state: :pending_manual})

  defp return_url(url, return_id) do
    url
    |> URI.parse()
    |> URI.append_query(URI.encode_query(%{"return_id" => return_id}))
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
