# Copyright (c) 2026 Truestamp, Inc.
# SPDX-License-Identifier: Apache-2.0

defmodule Truestamp.Verify.DrandVerify do
  @moduledoc """
  DrandVerify and the load checks of the drand pins, SPEC.md section 6.5: the check of a
  drand round's BLS12-381 signature under its chain's public key, which this library makes
  by the signature method, at DERIVE (section 10.2, step 9 (f)).

  `verify/3` takes a chain (`Drand.ChainInfo`, as `load/1` builds it from the pins), the
  round n and the signature s as the proof spells it, and gives `:ok` or `{:error, step}`,
  the first step of DrandVerify that refuses it:

  | Step | Refuses | Made by |
  |---|---|---|
  | 1 | s is not 96 lowercase hex characters (DRANDSIG) | this module |
  | 2 | the compression flag is not 1, or the infinity flag is not 0 | this module |
  | 3 | x, the integer s spells with those three bits cleared, is not below p | this module |
  | 4 | x^3 + 4 is not a square mod p (Euler's criterion) | this module |
  | 5 | the point is not in G1 | drand-ex, over blst |
  | 6 | n is not a round of drand, an integer from 1 to 2^64 - 1, so it has no message | this module |
  | 7 | the pairing check e(S, g2) = e(H(m), K_d) fails | drand-ex, over blst |

  Steps 2 to 4 are made here, from the bytes, ahead of drand-ex's own decoding, so a refusal
  names its step and a second encoding of a point never reaches the pairing check. drand-ex
  decodes s again, checks it is in G1, hashes m = SHA-256(uint64_be(n)) to G1 under the
  ciphersuite `BLS_SIG_BLS12381G1_XMD:SHA-256_SSWU_RO_NUL_`, and makes the pairing check.
  SHAPE holds every n to 1 or more, so step 6 refuses only when this function is called
  on its own.

  `load/1` makes the load checks of section 6.5 on one network's pins of
  `spec/drand-chains.json`: its members, `scheme` `bls-unchained-g1-rfc9380`, `period` at
  least 1, `chain_hash` the SHA-256 of uint32_be(`period`) || int64_be(`genesis_time`) ||
  the 96 bytes of `public_key` || the 32 bytes of `genesis_seed` || the ASCII bytes of
  `beacon_id`, and `public_key` a compressed point of G2, in G2 and not the identity.
  `Truestamp.Verify.Spec.DrandChains` makes them when the pins compile, and stops the
  build when one fails.

  `round_time/2` is the round time T(n) = `genesis_time` + (n - 1) x `period`, in Unix
  seconds.
  """

  alias Drand.{Beacon, ChainInfo}

  @typedoc "A step of DrandVerify (section 6.5)."
  @type step :: 1..7

  @typedoc "The load check of section 6.5 that a network's pins fail."
  @type load_failure ::
          :members
          | :scheme
          | :period
          | :genesis_time
          | :public_key
          | :genesis_seed
          | :chain_hash
          | :beacon_id

  @scheme "bls-unchained-g1-rfc9380"

  # The field prime of BLS12-381 (draft-irtf-cfrg-pairing-friendly-curves-11 section 4.2.1).
  @p 0x1A0111EA397FE69A4B1BA7B6434BACD764774B84F38512BF6730D2A0F6B0F6241EABFFFEB153FFFFB9FEFFFFFFFFAAAB

  # The generator of G1, compressed: a well-formed signature, so that a check of the public
  # key alone gives :bad_public_key exactly when the key does not decode. This relies on
  # drand-ex checking the public key before the signature, which its own tests hold it to
  # (a bad key is reported before a bad signature, since df59b99d).
  @g1_generator Base.decode16!(
                  "97f1d3a73197d7942695638c4fa9ac0fc3688c4f9774b905a14e3a3f171bac58" <>
                    "6c55e83ff97a1aeffb3af00adb22c6bb",
                  case: :lower
                )

  @members ~w(beacon_id chain_hash genesis_seed genesis_time period public_key scheme)

  @doc """
  DrandVerify(K_d, n, s) of section 6.5, with K_d the public key of `chain`: `:ok`, or
  `{:error, step}` for the first step that refuses it.
  """
  @spec verify(ChainInfo.t(), term(), term()) :: :ok | {:error, step()}
  def verify(%ChainInfo{} = chain, round, signature) do
    with {:ok, s} <- decode(signature),
         {:ok, x} <- point(s),
         :ok <- square(x) do
      # Step 5 is drand-ex's, before its pairing check, and needs a round with a message;
      # a value that is no round is checked for step 5 under round 1, then refused at 6.
      round? = round?(round)

      beacon = %Beacon{
        round: if(round?, do: round, else: 1),
        signature: s,
        randomness: Beacon.randomness(s)
      }

      case {Drand.Verify.verify(chain, beacon), round?} do
        {{:error, :bad_signature}, _round?} -> {:error, 5}
        {_outcome, false} -> {:error, 6}
        {:ok, true} -> :ok
        {{:error, _verification_failed}, true} -> {:error, 7}
      end
    end
  end

  # Step 1: the 48 bytes of a string that matches DRANDSIG.
  defp decode(signature) when is_binary(signature) and byte_size(signature) == 96 do
    case Base.decode16(signature, case: :lower) do
      {:ok, s} -> {:ok, s}
      :error -> {:error, 1}
    end
  end

  defp decode(_signature), do: {:error, 1}

  # Steps 2 and 3: the compression flag set, the infinity flag clear, and x below p.
  defp point(<<1::1, 0::1, _sign::1, x::unsigned-big-381>>) when x < @p, do: {:ok, x}
  defp point(<<1::1, 0::1, _sign::1, _x::unsigned-big-381>>), do: {:error, 3}
  defp point(_s), do: {:error, 2}

  # Step 4: x^3 + 4 has a square root mod p, by Euler's criterion; 0 is its own root.
  defp square(x) do
    a = rem(x * x * x + 4, @p)

    case :crypto.mod_pow(a, div(@p - 1, 2), @p) |> :binary.decode_unsigned() do
      euler when euler in [0, 1] -> :ok
      _non_residue -> {:error, 4}
    end
  end

  # Step 6: only a round of drand, from 1 to 2^64 - 1, has a message.
  defp round?(round), do: is_integer(round) and round in 1..0xFFFFFFFFFFFFFFFF

  @doc "The round time of round `round` of `chain`, in Unix seconds (section 6.5)."
  @spec round_time(ChainInfo.t(), pos_integer()) :: integer()
  def round_time(%ChainInfo{genesis_time: genesis_time, period: period}, round),
    do: genesis_time + (round - 1) * period

  @doc """
  The chain one network's pins of `spec/drand-chains.json` give, after the load checks of
  section 6.5: `{:ok, chain}`, or `{:error, check}` naming the first check that fails.
  """
  @spec load(term()) :: {:ok, ChainInfo.t()} | {:error, load_failure()}
  def load(pins) when is_map(pins) do
    with :ok <- check(Enum.sort(Map.keys(pins)) == @members, :members),
         :ok <- check(pins["scheme"] == @scheme, :scheme),
         {:ok, period} <- integer(pins["period"], 1..0xFFFFFFFF, :period),
         {:ok, genesis_time} <-
           integer(pins["genesis_time"], -0x8000000000000000..0x7FFFFFFFFFFFFFFF, :genesis_time),
         {:ok, public_key} <- hex(pins["public_key"], 96, :public_key),
         {:ok, genesis_seed} <- hex(pins["genesis_seed"], 32, :genesis_seed),
         {:ok, chain_hash} <- hex(pins["chain_hash"], 32, :chain_hash),
         :ok <- check(ascii?(pins["beacon_id"]), :beacon_id),
         preimage =
           <<period::unsigned-big-32, genesis_time::signed-big-64>> <>
             public_key <> genesis_seed <> pins["beacon_id"],
         :ok <- check(:crypto.hash(:sha256, preimage) == chain_hash, :chain_hash) do
      chain = %ChainInfo{
        public_key: public_key,
        period: period,
        genesis_time: genesis_time,
        genesis_seed: genesis_seed,
        chain_hash: chain_hash,
        scheme: @scheme,
        beacon_id: pins["beacon_id"]
      }

      with :ok <- check(key?(chain), :public_key), do: {:ok, chain}
    end
  end

  def load(_pins), do: {:error, :members}

  # The key is a compressed point of G2, in G2 and not the identity: drand-ex decodes it
  # before the signature, so a well-formed signature that does not verify leaves
  # :verification_failed exactly when the key decodes.
  defp key?(chain) do
    beacon = %Beacon{
      round: 1,
      signature: @g1_generator,
      randomness: Beacon.randomness(@g1_generator)
    }

    Drand.Verify.verify(chain, beacon) != {:error, :bad_public_key}
  end

  defp check(true, _failure), do: :ok
  defp check(false, failure), do: {:error, failure}

  defp integer(value, first..last//1, _failure)
       when is_integer(value) and value >= first and value <= last,
       do: {:ok, value}

  defp integer(_value, _range, failure), do: {:error, failure}

  defp hex(text, size, failure) when is_binary(text) and byte_size(text) == 2 * size do
    case Base.decode16(text, case: :lower) do
      {:ok, bytes} -> {:ok, bytes}
      :error -> {:error, failure}
    end
  end

  defp hex(_text, _size, failure), do: {:error, failure}

  defp ascii?(text), do: is_binary(text) and text =~ ~r/\A[\x21-\x7e]+\z/
end
