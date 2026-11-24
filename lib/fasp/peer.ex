# SPDX-License-Identifier: LGPL-3.0-only

defmodule Fasp.Peer do
  @moduledoc """
  One registration between this instance and a remote party.

  - `role`: our role in the relationship, `:server` (we are the fediverse server, the peer is a FASP) or `:provider` (we are the FASP, the peer is a fediverse server)
  - `base_url`: the base URL of the peer; may contain a path
  - `local_id`: the identifier we generated for the peer; the peer signs its requests with it as `keyid`
  - `remote_id`: the identifier the peer generated for us; we sign our requests with it as `keyid`
  - `private_key`: our key for this peer, as made by `Fasp.Keys.generate/0`
  - `remote_public_key`: the public key of the peer, as returned by `Fasp.Keys.decode_public_key/1`
  - `capabilities`: the enabled capabilities
  - `state`: the registration state, owned by the persistence layer
  """

  defstruct role: nil,
            base_url: nil,
            local_id: nil,
            remote_id: nil,
            private_key: nil,
            remote_public_key: nil,
            capabilities: [],
            state: nil

  @type t :: %__MODULE__{}
end
