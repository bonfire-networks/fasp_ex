# SPDX-License-Identifier: LGPL-3.0-only

defmodule Fasp.Client.HostMetaTest do
  use ExUnit.Case, async: true

  alias Fasp.Client.HostMeta

  @url "https://fasp.example.com/.well-known/host-meta.json"

  defp mock_body(status, body) do
    Tesla.Mock.mock(fn %{method: :get, url: @url} -> %Tesla.Env{status: status, body: body} end)
  end

  test "reads the base URL and the manual registration link" do
    mock_body(
      200,
      Jason.encode!(%{
        "links" => [
          %{"href" => "https://fasp.example.com/api", "rel" => "https://fasp.dev/ns#baseUrl"},
          %{
            "href" => "https://fasp.example.com/sign-up",
            "rel" => "https://fasp.dev/ns#manualRegistration"
          },
          %{"href" => "https://other.example/", "rel" => "self"}
        ]
      })
    )

    assert {:ok,
            %{
              base_url: "https://fasp.example.com/api",
              manual_registration: "https://fasp.example.com/sign-up"
            }} = HostMeta.fetch("fasp.example.com")
  end

  test "the manual registration link is optional" do
    mock_body(
      200,
      Jason.encode!(%{
        "links" => [
          %{"href" => "https://fasp.example.com/api", "rel" => "https://fasp.dev/ns#baseUrl"}
        ]
      })
    )

    assert {:ok, %{base_url: "https://fasp.example.com/api", manual_registration: nil}} =
             HostMeta.fetch("fasp.example.com")
  end

  test "accepts a URL as well as a bare host" do
    mock_body(200, Jason.encode!(%{"links" => [%{"href" => "https://x/", "rel" => "https://fasp.dev/ns#baseUrl"}]}))

    assert {:ok, %{base_url: "https://x/"}} = HostMeta.fetch("https://fasp.example.com")
  end

  test "a missing base URL is an error" do
    mock_body(
      200,
      Jason.encode!(%{
        "links" => [
          %{
            "href" => "https://fasp.example.com/sign-up",
            "rel" => "https://fasp.dev/ns#manualRegistration"
          }
        ]
      })
    )

    assert {:error, :missing_base_url} = HostMeta.fetch("fasp.example.com")
  end

  test "a document without links is an error" do
    mock_body(200, Jason.encode!(%{"subject" => "x"}))
    assert {:error, :missing_base_url} = HostMeta.fetch("fasp.example.com")
  end

  test "a body that is not JSON is an error" do
    mock_body(200, "<XRD><Link rel=\"https://fasp.dev/ns#baseUrl\"/></XRD>")
    assert {:error, :invalid_host_meta} = HostMeta.fetch("fasp.example.com")
  end

  test "a non-200 status is an error" do
    mock_body(404, "not found")
    assert {:error, {:http_status, 404}} = HostMeta.fetch("fasp.example.com")
  end

  test "a transport error is passed on" do
    Tesla.Mock.mock(fn _ -> {:error, :econnrefused} end)
    assert {:error, :econnrefused} = HostMeta.fetch("fasp.example.com")
  end
end
