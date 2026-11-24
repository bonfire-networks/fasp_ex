# SPDX-License-Identifier: LGPL-3.0-only

defmodule Fasp.SignedResponse do
  @moduledoc "Builds a `Tesla.Env` response the way a FASP signs it: over `@status` and `content-digest`."

  alias HTTPSignatures.{ContentDigest, RFC9421}

  @doc """
  Options: `:components`, `:signed_status` (the status the signature covers), `:digest` (the header value), `:created` (default now, `nil` leaves it out) and `:keyid` (`nil` leaves it out, like fasp_ruby).
  """
  def signed_response(status, body, key, opts \\ []) do
    digest = ContentDigest.build(body)
    components = opts[:components] || ["@status", "content-digest"]
    values = %{"@status" => to_string(opts[:signed_status] || status), "content-digest" => digest}

    created = Keyword.get(opts, :created, System.os_time(:second))
    keyid = Keyword.get(opts, :keyid, "fasp-key-id")

    raw_params =
      "(" <>
        Enum.map_join(components, " ", &~s("#{&1}")) <>
        ")" <>
        if(created, do: ";created=#{created}", else: "") <>
        if(keyid, do: ~s(;keyid="#{keyid}"), else: "")

    sig_bytes =
      values
      |> RFC9421.build_signature_base(components, raw_params)
      |> :public_key.sign(:none, key)

    sig_input = "sig1=" <> raw_params
    sig = "sig1=:" <> Base.encode64(sig_bytes) <> ":"

    %Tesla.Env{
      status: status,
      body: body,
      headers: [
        {"content-type", "application/json"},
        {"content-digest", opts[:digest] || digest},
        {"signature-input", sig_input},
        {"signature", sig}
      ]
    }
  end
end
