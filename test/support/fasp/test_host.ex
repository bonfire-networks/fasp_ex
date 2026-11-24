# SPDX-License-Identifier: LGPL-3.0-only

defmodule Fasp.TestHost do
  @moduledoc "A host application for tests: mounts the provider routes the way an app would."

  use Plug.Router

  plug :match
  plug :dispatch

  get "/.well-known/host-meta.json", to: Fasp.Provider.HostMeta

  forward "/fasp/provider", to: Fasp.Provider.Router

  match _ do
    send_resp(conn, 404, "")
  end
end
