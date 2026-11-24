# SPDX-License-Identifier: LGPL-3.0-only

defmodule Fasp.KeysTest do
  use ExUnit.Case, async: true

  alias Fasp.Keys

  test "a decoded public key verifies a signature made by its private key" do
    private = Keys.generate()
    assert {:ed_pri, :ed25519, pub, priv} = private
    assert byte_size(pub) == 32
    assert byte_size(priv) == 32

    encoded = Keys.encode_public_key(private)
    assert {:ok, {:ed_pub, :ed25519, ^pub} = public} = Keys.decode_public_key(encoded)

    {sig_input, sig} =
      HTTPSignatures.RFC9421.sign(private, "abc", %{"@method" => "GET"}, components: ["@method"])

    signature_map = HTTPSignatures.RFC9421.parse(sig_input, sig)
    assert HTTPSignatures.RFC9421.verify(%{"@method" => "GET"}, signature_map, public)
    refute HTTPSignatures.RFC9421.verify(%{"@method" => "POST"}, signature_map, public)
  end

  test "the encoded public key is the standard base64 of the 32 raw bytes" do
    private = Keys.generate()
    {:ed_pri, :ed25519, pub, _} = private

    assert Keys.encode_public_key(private) == Base.encode64(pub)
    assert Keys.encode_public_key({:ed_pub, :ed25519, pub}) == Base.encode64(pub)
  end

  test "decodes the public key of the specification example" do
    assert {:ok, {:ed_pub, :ed25519, raw}} =
             Keys.decode_public_key("FbUJDVCftINc9FlgRu2jLagCVvOa7I2Myw8aidvkong=")

    assert byte_size(raw) == 32
  end

  test "rejects keys that are not base64 or not 32 bytes" do
    assert {:error, :invalid_public_key} = Keys.decode_public_key("not base64!")
    assert {:error, :invalid_public_key} = Keys.decode_public_key(Base.encode64("too short"))
    assert {:error, :invalid_public_key} = Keys.decode_public_key(nil)
  end

  test "generate_id makes distinct ids that are safe in a keyid and a url" do
    ids = for _ <- 1..50, do: Keys.generate_id()

    assert length(Enum.uniq(ids)) == 50
    assert Enum.all?(ids, &(&1 =~ ~r/\A[a-z2-7]{16}\z/))
  end
end
