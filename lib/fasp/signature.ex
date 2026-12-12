# SPDX-License-Identifier: LGPL-3.0-only

defmodule Fasp.Signature do
  @moduledoc """
  The RFC 9421 pieces shared by the client role (`Fasp.SignedRequest`) and the plugs (both roles): the signature base values of a request, signing of requests and responses, and verification with the coverage and `created` checks.

  Requests are signed over `@method`, `@target-uri` and `content-digest`, responses over `@status` and `content-digest`. `created` has to be within 300 seconds of now.
  """

  alias HTTPSignatures.RFC9421

  @request_components ["@method", "@target-uri", "content-digest"]
  @response_components ["@status", "content-digest"]
  @max_skew_seconds 300

  @doc "The components a request signature has to cover: `@method`, `@target-uri`, `content-digest`."
  def request_components, do: @request_components

  @doc "The components a response signature has to cover: `@status`, `content-digest`."
  def response_components, do: @response_components

  @doc "The component values `HTTPSignatures.RFC9421` builds the base of a request from: the sub-components `@target-uri` is rebuilt from, plus `@method` and `content-digest`."
  def request_values(method, url, content_digest) do
    uri = URI.parse(url)

    %{
      "@method" => method |> to_string() |> String.upcase(),
      "@scheme" => uri.scheme,
      "@authority" => authority(uri),
      "@path" => if(uri.path in [nil, ""], do: "/", else: uri.path),
      "content-digest" => content_digest
    }
    |> then(fn values ->
      if uri.query not in [nil, ""], do: Map.put(values, "@query", uri.query), else: values
    end)
  end

  @doc "Signs a request: returns `{signature_input, signature}` header values. `extra_headers` (`{name, value}` pairs) are covered after the usual components, under their lowercase names."
  def sign_request(private_key, keyid, method, url, content_digest, extra_headers \\ []) do
    extra = Enum.map(extra_headers, fn {name, value} -> {String.downcase(name), String.trim(value)} end)

    RFC9421.sign(
      private_key,
      keyid,
      Map.merge(request_values(method, url, content_digest), Map.new(extra)),
      components: @request_components ++ Enum.map(extra, &elem(&1, 0))
    )
  end

  @doc "Signs a response: returns `{signature_input, signature}` header values."
  def sign_response(private_key, keyid, status, content_digest) do
    RFC9421.sign(
      private_key,
      keyid,
      %{"@status" => to_string(status), "content-digest" => content_digest},
      components: @response_components
    )
  end

  @doc """
  Verifies a parsed signature (`HTTPSignatures.RFC9421.parse/2`) over `values`.

  The signature has to cover all `required` components and verify with `public_key`, and `created` has to be within 300 seconds of now. Returns `:ok`, `{:error, :invalid_signature}` or `{:error, :invalid_created}`; `created` is only trusted after the signature verified.
  """
  def verify(signature_map, values, required, public_key) do
    covered? = Enum.all?(required, &(&1 in List.wrap(signature_map["headers"])))

    if covered? and RFC9421.verify(values, signature_map, public_key) do
      check_created(signature_map["created"])
    else
      {:error, :invalid_signature}
    end
  end

  defp check_created(created) when is_integer(created) do
    if abs(System.os_time(:second) - created) <= @max_skew_seconds,
      do: :ok,
      else: {:error, :invalid_created}
  end

  defp check_created(_), do: {:error, :invalid_created}

  defp authority(%URI{host: host, port: port, scheme: scheme}) do
    host = String.downcase(host)
    if port in [nil, URI.default_port(scheme)], do: host, else: "#{host}:#{port}"
  end
end
