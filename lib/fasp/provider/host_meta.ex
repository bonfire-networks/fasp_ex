# SPDX-License-Identifier: LGPL-3.0-only

defmodule Fasp.Provider.HostMeta do
  @moduledoc """
  Provider role: serves `host-meta.json`: a `https://fasp.dev/ns#baseUrl` link to `base_url(:provider)`, and a `https://fasp.dev/ns#manualRegistration` link when `registration_policy(%{}, conn)` (with the conn of the host-meta request) is `{:manual, url}`.

  The file lives at the root of the host, not under the base URL, so a host application mounts this plug on its own:

      get "/.well-known/host-meta.json", to: Fasp.Provider.HostMeta
  """

  @behaviour Plug

  import Plug.Conn

  alias Fasp.Adapter

  @impl true
  def init(opts), do: opts

  @impl true
  def call(conn, _opts) do
    adapter = Adapter.impl()

    links =
      [%{"rel" => "https://fasp.dev/ns#baseUrl", "href" => adapter.base_url(:provider)}] ++
        case adapter.registration_policy(%{}, conn) do
          {:manual, url} -> [%{"rel" => "https://fasp.dev/ns#manualRegistration", "href" => url}]
          _ -> []
        end

    conn
    |> put_resp_content_type("application/json")
    |> send_resp(200, Jason.encode!(%{"links" => links}))
  end
end
