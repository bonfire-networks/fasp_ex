# SPDX-License-Identifier: LGPL-3.0-only

defmodule Fasp.Keys do
  @moduledoc """
  Ed25519 keys for FASP registrations.

  Keys use the shapes `HTTPSignatures.RFC9421` expects: `{:ed_pri, :ed25519, public, private}` and `{:ed_pub, :ed25519, public}`, with raw 32-byte binaries. On the wire a public key is the standard base64 of its raw 32 bytes.
  """

  @doc "Generates a new Ed25519 keypair."
  def generate do
    {public, private} = :crypto.generate_key(:eddsa, :ed25519)
    {:ed_pri, :ed25519, public, private}
  end

  @doc "Base64-encodes the raw public key of a private or public key, for the registration payload."
  def encode_public_key({:ed_pri, :ed25519, public, _private}), do: Base.encode64(public)
  def encode_public_key({:ed_pub, :ed25519, public}), do: Base.encode64(public)

  @doc "Decodes a base64 public key received from a peer."
  def decode_public_key(encoded) when is_binary(encoded) do
    with {:ok, <<_::binary-size(32)>> = public} <- Base.decode64(encoded) do
      {:ok, {:ed_pub, :ed25519, public}}
    else
      _ -> {:error, :invalid_public_key}
    end
  end

  def decode_public_key(_), do: {:error, :invalid_public_key}

  @doc "A random identifier (16 lowercase base32 characters) for a peer, usable as `keyid` and in a URL."
  def generate_id, do: Base.encode32(:crypto.strong_rand_bytes(10), case: :lower, padding: false)
end
