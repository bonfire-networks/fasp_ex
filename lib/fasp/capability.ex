# SPDX-License-Identifier: LGPL-3.0-only

defmodule Fasp.Capability do
  @moduledoc """
  What a library that implements a capability (eg. `fasp_ex_media` for `rms`) tells the app about it, so the app can show it before the capability is turned on.

  Map the capability's id to its module with `config :fasp_ex, capabilities: %{"rms" => Fasp.Media.Capability}`, and read it with `Fasp.Client.Capabilities.details/2`. A capability without a module has no details.
  """

  @doc """
  The details of the capability at `peer`, as a keyword list of a key and the strings to show for it (eg. `content_types: ["image/png"]`), in the order to show them.

  Makes the signed request of the capability itself, and returns its error as it is. The peer does not have to have the capability enabled, but a provider may refuse until it is: the answer is then an error, not an empty list.
  """
  @callback details(peer :: Fasp.Peer.t()) :: {:ok, [{atom, [String.t()]}]} | {:error, term}
end
