# SPDX-License-Identifier: LGPL-3.0-only

defmodule Fasp.ProviderInfo do
  @moduledoc "The information a FASP serves about itself, read by its fediverse servers."

  @doc """
  Fetches `GET /provider_info` from the peer.

  Returns `{:ok, info}` with the decoded JSON object (`name`, `privacyPolicy`, `capabilities`, and optionally `signInUrl`, `contactEmail`, `fediverseAccount`), `{:error, {:unexpected_status, status}}`, `{:error, :invalid_response}` when the body is not a JSON object, or a `Fasp.Client.request/4` error.
  """
  def fetch(%Fasp.Peer{} = peer) do
    case Fasp.Client.request(peer, :get, "/provider_info", nil) do
      {:ok, %{status: 200, body: %{} = info}} -> {:ok, info}
      {:ok, %{status: 200}} -> {:error, :invalid_response}
      {:ok, %{status: status}} -> {:error, {:unexpected_status, status}}
      {:error, _} = error -> error
    end
  end
end
