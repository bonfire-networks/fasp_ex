# SPDX-License-Identifier: LGPL-3.0-only

defmodule Fasp.HTTPTest do
  use ExUnit.Case, async: false

  setup do
    on_exit(fn -> Application.delete_env(:fasp_ex, :tesla_middleware) end)
  end

  test "the client uses the adapter from config and adds the configured middleware" do
    Application.put_env(:fasp_ex, :tesla_middleware, [{Tesla.Middleware.Headers, [{"x-extra", "1"}]}])

    Tesla.Mock.mock(fn %{url: "https://fasp.example.com/ping"} = env ->
      %Tesla.Env{status: 200, body: Tesla.get_header(env, "x-extra")}
    end)

    assert {:ok, %Tesla.Env{status: 200, body: "1"}} =
             Tesla.request(Fasp.HTTP.client(), method: :get, url: "https://fasp.example.com/ping")
  end

  test "Fasp.Peer has the fields of a registration" do
    peer = %Fasp.Peer{}

    assert Map.keys(peer) -- [:__struct__] |> Enum.sort() ==
             Enum.sort([
               :role,
               :base_url,
               :local_id,
               :remote_id,
               :private_key,
               :remote_public_key,
               :capabilities,
               :state
             ])

    assert peer.capabilities == []
  end
end
