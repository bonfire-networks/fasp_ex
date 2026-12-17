# SPDX-License-Identifier: LGPL-3.0-only

defmodule Fasp.Client.Capabilities do
  @moduledoc """
  Client role: activation of the capabilities of a FASP.

  A change is stored through the `Fasp.Adapter` only after the FASP answered 204. The enabled capabilities of a `Fasp.Peer` are a list of `%{"id" => id, "version" => version}`, as in the provider info.
  """

  alias Fasp.{Adapter, Peer, SignedRequest}

  @doc """
  Sends `POST /capabilities/<id>/<major version>/activation` (`"1.4"` is sent as `1`) and stores the capability on the peer after 204.

  Returns `{:ok, peer}`, `{:error, :unknown_capability}` for 404, `{:error, {:unexpected_status, status}}`, or a `Fasp.SignedRequest.request/4` error. Nothing is stored on an error.
  """
  def activate(%Peer{} = peer, id, version) do
    capability = %{"id" => id, "version" => version}

    with :ok <- send_activation(peer, :post, id, version) do
      Adapter.impl().update_peer(peer, %{
        capabilities: Enum.uniq(peer.capabilities ++ [capability])
      })
    end
  end

  @doc """
  Sends `DELETE /capabilities/<id>/<version>/activation` and removes the capability from the peer after 204. Same results as `activate/3`.
  """
  def deactivate(%Peer{} = peer, id, version) do
    capability = %{"id" => id, "version" => version}

    with :ok <- send_activation(peer, :delete, id, version) do
      Adapter.impl().update_peer(peer, %{capabilities: List.delete(peer.capabilities, capability)})
    end
  end

  @doc """
  The details of the capability `id` at `peer`, from the module mapped to that id in `config :fasp_ex, capabilities: %{id => module}` (a `Fasp.Capability`): `{:ok, [{key, [string]}]}`, or the module's error as it is.

  Returns `{:error, :unknown_capability}` when no module is mapped to the id, or the module is not loaded (eg. its library is not a dependency). This makes the request of the capability when a module exists, each time it is called: cache the answer in the app. It does not read `peer.capabilities`, so it works before the capability is turned on, unless the provider refuses. Capabilities with no module (eg. `callback`) never have details.
  """
  def details(%Peer{} = peer, id) do
    capabilities = Application.get_env(:fasp_ex, :capabilities, %{})

    with module when is_atom(module) and not is_nil(module) <- Map.get(capabilities, id),
         true <- Code.ensure_loaded?(module),
         true <- function_exported?(module, :details, 1) do
      module.details(peer)
    else
      _ -> {:error, :unknown_capability}
    end
  end

  defp send_activation(peer, method, id, version) do
    path = "/capabilities/#{segment(id)}/#{segment(major(version))}/activation"

    case SignedRequest.request(peer, method, path, nil) do
      {:ok, %{status: 204}} -> :ok
      {:ok, %{status: 404}} -> {:error, :unknown_capability}
      {:ok, %{status: status}} -> {:error, {:unexpected_status, status}}
      {:error, _} = error -> error
    end
  end

  # the path names the major version ("1.4" is 1), as the spec examples and fasp_ruby do
  defp major(version), do: version |> String.split(".") |> hd()

  defp segment(value), do: URI.encode(value, &URI.char_unreserved?/1)
end
