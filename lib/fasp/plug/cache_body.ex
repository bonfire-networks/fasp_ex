# SPDX-License-Identifier: LGPL-3.0-only

defmodule Fasp.Plug.CacheBody do
  @moduledoc """
  Both roles: a `Plug.Parsers` `:body_reader` that keeps the raw request body in `conn.assigns.fasp_raw_body`, because `Fasp.Plug.VerifySignature` checks the `content-digest` against the exact bytes received.

      plug Plug.Parsers,
        parsers: [:json],
        json_decoder: Jason,
        body_reader: {Fasp.Plug.CacheBody, :read_body, []}

  A host application that already has a body reader assigns the raw body to `:fasp_raw_body` itself.
  """

  import Plug.Conn

  @doc "Reads the whole body (all chunks) and caches it."
  def read_body(conn, opts) do
    with {:ok, body, conn} <- read_all(conn, opts, []) do
      {:ok, body, assign(conn, :fasp_raw_body, body)}
    end
  end

  defp read_all(conn, opts, acc) do
    case Plug.Conn.read_body(conn, opts) do
      {:ok, chunk, conn} -> {:ok, IO.iodata_to_binary([acc, chunk]), conn}
      {:more, chunk, conn} -> read_all(conn, opts, [acc, chunk])
      {:error, _} = error -> error
    end
  end
end
