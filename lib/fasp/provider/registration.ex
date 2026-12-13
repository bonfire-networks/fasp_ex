# SPDX-License-Identifier: LGPL-3.0-only

defmodule Fasp.Provider.Registration do
  @moduledoc """
  Provider role: registration of a client with us, as its FASP (`role: :provider`). `Fasp.Provider.Router` calls it for `POST /registration`.
  """

  alias Fasp.{Adapter, Keys, Peer}

  @doc """
  Handles the params of `POST /registration` (`baseUrl`, `faspId`, `publicKey`).

  The policy of the adapter comes first and sees the raw params and the `conn` of the request. Then:
  - `{:error, :closed}` when the policy is `:closed`
  - `{:invalid, errors}` when a param is invalid, `errors` being a list of `%{"detail" => _, "pointer" => _}`
  - `{:manual, url}` when the policy is `{:manual, url}` and the params are valid
  - `{:ok, %{"serverId" => id, "publicKey" => key}}` when the policy is `:open` and the params are valid; the peer is stored with a new keypair, `local_id` = `serverId` (the `keyid` the server signs with), `remote_id` = `faspId`
  """
  def create(params, %Plug.Conn{} = conn) when is_map(params) do
    adapter = Adapter.impl()

    with policy when policy != :closed <- adapter.registration_policy(params, conn),
         {:ok, base_url, fasp_id, public_key} <- validate(params) do
      case policy do
        :open -> store(adapter, base_url, fasp_id, public_key)
        {:manual, url} -> {:manual, url}
      end
    else
      :closed -> {:error, :closed}
      {:invalid, _} = invalid -> invalid
    end
  end

  defp store(adapter, base_url, fasp_id, public_key) do
    private_key = Fasp.Adapter.private_key()

    {:ok, peer} =
      adapter.insert_peer(%Peer{
        role: :provider,
        base_url: base_url,
        local_id: Keys.generate_id(),
        remote_id: fasp_id,
        private_key: private_key,
        remote_public_key: public_key,
        state: :registered
      })

    {:ok, %{"serverId" => peer.local_id, "publicKey" => Keys.encode_public_key(private_key)}}
  end

  defp validate(params) do
    base_url = params["baseUrl"]
    fasp_id = params["faspId"]

    {key_result, key_error} =
      case Keys.decode_public_key(params["publicKey"]) do
        {:ok, key} -> {key, []}
        {:error, _} -> {nil, [error("/publicKey", "must be a base64 encoded Ed25519 public key (32 bytes)")]}
      end

    errors =
      Enum.reject(
        [
          if(valid_url?(base_url), do: nil, else: error("/baseUrl", "must be an http or https URL")),
          if(is_binary(fasp_id) and fasp_id != "", do: nil, else: error("/faspId", "must be a non-empty string"))
        ],
        &is_nil/1
      ) ++ key_error

    if errors == [], do: {:ok, base_url, fasp_id, key_result}, else: {:invalid, errors}
  end

  defp valid_url?(url) when is_binary(url) do
    match?(%URI{scheme: scheme, host: host} when scheme in ["http", "https"] and host not in [nil, ""], URI.parse(url))
  end

  defp valid_url?(_), do: false

  defp error(pointer, detail), do: %{"pointer" => pointer, "detail" => detail}
end
