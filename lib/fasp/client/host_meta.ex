# SPDX-License-Identifier: LGPL-3.0-only

defmodule Fasp.Client.HostMeta do
  @moduledoc """
  Client role: discovery of a FASP through its `/.well-known/host-meta.json` (RFC 6415, JSON form). The provider side is `Fasp.Provider.HostMeta`.
  """

  @base_url_rel "https://fasp.dev/ns#baseUrl"
  @manual_registration_rel "https://fasp.dev/ns#manualRegistration"

  @doc """
  Fetches the host metadata of a FASP.

  Takes a bare host (`"fasp.example.com"`, fetched over HTTPS) or a URL with a scheme (`"http://localhost:3000"`).

  Returns `{:ok, %{base_url: url, manual_registration: url | nil}}`, or `{:error, reason}`: `:missing_base_url` when the document has no `#{@base_url_rel}` link, `:invalid_host_meta` when the body is not a JSON object, `{:http_status, status}` for any status other than 200, or the transport error.
  """
  def fetch(host) when is_binary(host) do
    with {:ok, %Tesla.Env{status: 200, body: body}} <-
           Tesla.request(Fasp.HTTP.client(),
             method: :get,
             url: url(host),
             headers: [{"accept", "application/json"}]
           ),
         {:ok, doc} <- decode(body) do
      parse(doc)
    else
      {:ok, %Tesla.Env{status: status}} -> {:error, {:http_status, status}}
      {:error, _} = error -> error
    end
  end

  defp url(host) do
    origin = if String.contains?(host, "://"), do: host, else: "https://" <> host
    String.trim_trailing(origin, "/") <> "/.well-known/host-meta.json"
  end

  defp decode(body) when is_binary(body) do
    case Jason.decode(body) do
      {:ok, %{} = doc} -> {:ok, doc}
      _ -> {:error, :invalid_host_meta}
    end
  end

  defp decode(_), do: {:error, :invalid_host_meta}

  defp parse(doc) do
    links = List.wrap(doc["links"])

    case href(links, @base_url_rel) do
      nil -> {:error, :missing_base_url}
      base_url -> {:ok, %{base_url: base_url, manual_registration: href(links, @manual_registration_rel)}}
    end
  end

  defp href(links, rel) do
    Enum.find_value(links, fn
      %{"rel" => ^rel, "href" => href} when is_binary(href) and href != "" -> href
      _ -> nil
    end)
  end
end
