# SPDX-License-Identifier: LGPL-3.0-only

defmodule Fasp.SignedRequest do
  @moduledoc """
  Signed requests to a peer, with verification of the signed response. Client role: the `Fasp.Client.*` modules call it.

  Requests carry `content-digest` and an RFC 9421 signature over `@method`, `@target-uri` and `content-digest`, with `keyid` set to the id the peer assigned to us (`remote_id` of the `Fasp.Peer`). Responses must be signed over `@status` and `content-digest` with the public key of the peer, with `created` within 300 seconds of now. The response `keyid` is never required.
  """

  alias Fasp.Signature
  alias HTTPSignatures.{ContentDigest, RFC9421}

  @doc """
  Sends a signed request to `path` under the base URL of the peer.

  `body` is a map encoded as JSON, or `nil` for no body. `path` may carry a query string. `extra_headers` is a list of `{name, value}` pairs that are sent and covered by the signature after `content-digest`.

  Returns `{:ok, %{status: status, body: decoded_json_or_nil}}` for a verified response of any status other than 429, or an error:
  - `{:error, {:rate_limited, seconds}}` for 429 (`seconds` from `Retry-After`, or `nil`); the response is not verified
  - `{:error, {:unsigned_response, status}}` when `content-digest`, `signature-input` or `signature` is missing (the status keeps an unsigned 401 or 503 diagnosable)
  - `{:error, :invalid_digest}` when the body does not match `content-digest`
  - `{:error, :invalid_signature}` when the signature does not cover `@status` and `content-digest`, or does not verify with the key of the peer
  - `{:error, :invalid_created}` when the verified signature has no `created`, or `created` is more than 300 seconds from now
  - `{:error, :invalid_json}` when the body of a verified response is not JSON
  - the transport error otherwise
  """
  def request(%Fasp.Peer{} = peer, method, path, body, extra_headers \\ [])
      when is_atom(method) and is_binary(path) and is_list(extra_headers) do
    json = encode(body)
    url = String.trim_trailing(peer.base_url, "/") <> path
    content_digest = ContentDigest.build(json)

    {sig_input, sig} =
      Signature.sign_request(peer.private_key, peer.remote_id, method, url, content_digest, extra_headers)

    headers =
      [
        {"accept", "application/json"},
        {"content-digest", content_digest},
        {"signature-input", sig_input},
        {"signature", sig}
      ] ++ if(body, do: [{"content-type", "application/json"}], else: []) ++
        Enum.map(extra_headers, fn {name, value} -> {String.downcase(name), value} end)

    with {:ok, env} <-
           Tesla.request(Fasp.HTTP.client(),
             method: method,
             url: url,
             body: json,
             headers: headers
           ) do
      handle_response(peer, env)
    end
  end

  defp encode(nil), do: ""
  defp encode(body), do: Jason.encode!(body)

  defp handle_response(_peer, %Tesla.Env{status: 429} = env) do
    seconds =
      case Integer.parse(get_header(env, "retry-after") || "") do
        {seconds, ""} -> seconds
        _ -> nil
      end

    {:error, {:rate_limited, seconds}}
  end

  defp handle_response(peer, %Tesla.Env{status: status} = env) do
    body = env.body || ""

    with :ok <- verify_response(peer, env, body),
         {:ok, decoded} <- decode(body) do
      {:ok, %{status: status, body: decoded}}
    end
  end

  defp verify_response(peer, env, body) do
    with digest when is_binary(digest) <- get_header(env, "content-digest"),
         sig_input when is_binary(sig_input) <- get_header(env, "signature-input"),
         sig when is_binary(sig) <- get_header(env, "signature") do
      with :ok <- if(ContentDigest.verify(body, digest), do: :ok, else: {:error, :invalid_digest}) do
        verify_signature(peer, env, digest, sig_input, sig)
      end
    else
      _ -> {:error, {:unsigned_response, env.status}}
    end
  end

  defp verify_signature(peer, env, digest, sig_input, sig) do
    signature_map = RFC9421.parse(sig_input, sig)

    # `keyid` is not checked, FASPs may leave it out
    Signature.verify(
      signature_map,
      %{"@status" => to_string(env.status), "content-digest" => digest},
      Signature.response_components(),
      peer.remote_public_key
    )
  end

  defp decode(""), do: {:ok, nil}

  defp decode(body) do
    case Jason.decode(body) do
      {:ok, decoded} -> {:ok, decoded}
      {:error, _} -> {:error, :invalid_json}
    end
  end

  defp get_header(%Tesla.Env{headers: headers}, name) do
    Enum.find_value(headers, fn {key, value} ->
      if String.downcase(key) == name, do: value
    end)
  end
end
