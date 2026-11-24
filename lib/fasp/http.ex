# SPDX-License-Identifier: LGPL-3.0-only

defmodule Fasp.HTTP do
  @moduledoc """
  Builds the Tesla client used for all outgoing requests.

  The adapter and extra middleware come from the `:fasp_ex` application environment, read on every call:

      config :fasp_ex,
        tesla_adapter: Tesla.Adapter.Httpc,
        tesla_middleware: [MyApp.SSRFMiddleware]

  The client adds no body encoding or decoding: bodies stay raw, because digests and signatures cover the exact bytes.
  """

  @doc "The Tesla client for outgoing requests (client role: FASP calls; provider role: none)."
  def client do
    Tesla.client(
      Application.get_env(:fasp_ex, :tesla_middleware, []),
      Application.get_env(:fasp_ex, :tesla_adapter, Tesla.Adapter.Httpc)
    )
  end
end
