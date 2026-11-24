# SPDX-License-Identifier: LGPL-3.0-only

defmodule Fasp.TestSignedRequest do
  @moduledoc "Builds a `Plug.Conn` the way a peer signs a request: over `@method`, `@target-uri` and `content-digest`."

  alias HTTPSignatures.{ContentDigest, RFC9421}

  @doc """
  Options: `:components` (default the three above), `:created` (default now), `:digest` (the header value; `false` leaves the header out), `:signed_url` (the URL the signature covers, default `url`), `:signed_method` (default `method`), `:sign` (`false` sends no signature headers), `:conn_url` (the URL the plug receives, default `url`).
  """
  def conn(method, url, body, key, keyid, opts \\ []) do
    signed_url = Keyword.get(opts, :signed_url, url)
    signed_method = Keyword.get(opts, :signed_method, method)
    digest = ContentDigest.build(body)
    uri = URI.parse(signed_url)

    values =
      %{
        "@method" => signed_method |> to_string() |> String.upcase(),
        "@scheme" => uri.scheme,
        "@authority" => if(uri.port == URI.default_port(uri.scheme), do: uri.host, else: "#{uri.host}:#{uri.port}"),
        "@path" => uri.path,
        "content-digest" => digest
      }
      |> then(&if uri.query, do: Map.put(&1, "@query", uri.query), else: &1)

    {sig_input, sig} =
      RFC9421.sign(key, keyid, values,
        components: opts[:components] || ["@method", "@target-uri", "content-digest"],
        created: Keyword.get(opts, :created, System.os_time(:second))
      )

    headers =
      [{"content-type", "application/json"}] ++
        if(opts[:digest] == false, do: [], else: [{"content-digest", opts[:digest] || digest}]) ++
        if(opts[:sign] == false, do: [], else: [{"signature-input", sig_input}, {"signature", sig}])

    Enum.reduce(headers, Plug.Test.conn(method, Keyword.get(opts, :conn_url, url), body), fn {k, v}, conn ->
      Plug.Conn.put_req_header(conn, k, v)
    end)
  end
end
