# SPDX-License-Identifier: LGPL-3.0-only

defmodule Fasp.InProcess do
  @moduledoc """
  Connects `Fasp.SignedRequest` and the `Fasp.Client.*` modules to `Fasp.TestHost` without a network: `Tesla.Mock` answers every request by running the host plug in the calling process, as the instance whose host the URL names (`Fasp.TestAdapter.as/2`).
  """

  alias Fasp.TestAdapter

  @doc "Mocks all HTTP for the given instance names (their hosts come from `Fasp.TestAdapter.host/1`)."
  def mock(instances) do
    hosts = Map.new(instances, &{TestAdapter.host(&1), &1})

    Tesla.Mock.mock(fn %Tesla.Env{url: url} = env ->
      case Map.fetch(hosts, URI.parse(url).host) do
        {:ok, instance} -> TestAdapter.as(instance, fn -> dispatch(env) end)
        :error -> {:error, :nxdomain}
      end
    end)
  end

  defp dispatch(env) do
    conn =
      Enum.reduce(env.headers, Plug.Test.conn(env.method, env.url, env.body || ""), fn {k, v}, conn ->
        Plug.Conn.put_req_header(conn, k, v)
      end)

    conn = Fasp.TestHost.call(conn, Fasp.TestHost.init([]))

    %Tesla.Env{
      status: conn.status,
      headers: conn.resp_headers,
      body: IO.iodata_to_binary(conn.resp_body || "")
    }
  end
end
