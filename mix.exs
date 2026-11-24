# SPDX-License-Identifier: LGPL-3.0-only

defmodule Fasp.MixProject do
  use Mix.Project

  def project do
    [
      app: :fasp_ex,
      description:
        "Fediverse Auxiliary Service Providers (FASP): protocol library for the fediverse server and provider roles",
      version: "0.1.0",
      elixir: "~> 1.15",
      elixirc_paths: elixirc_paths(Mix.env()),
      start_permanent: Mix.env() == :prod,
      deps: deps(),
      package: package()
    ]
  end

  def application do
    [
      extra_applications: [:logger, :crypto, :inets, :ssl]
    ]
  end

  defp deps do
    [
      {:http_signatures, path: "../http_signatures"},
      {:tesla, "~> 1.2"},
      {:jason, "~> 1.0"},
      {:plug, "~> 1.14"}
    ]
  end

  defp elixirc_paths(:test), do: ["lib", "test/support"]
  defp elixirc_paths(_), do: ["lib"]

  defp package do
    [
      licenses: ["LGPL-3.0-only"],
      links: %{}
    ]
  end
end
