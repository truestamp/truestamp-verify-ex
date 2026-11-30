# Copyright (c) 2026 Truestamp, Inc.
# SPDX-License-Identifier: Apache-2.0

defmodule Truestamp.Verify.DrandVerifyTest do
  @moduledoc """
  DrandVerify and the load checks of the drand pins (SPEC.md section 6.5): every case of
  `vectors/corpus/drand.json` gives its outcome and the step that refuses it, and the pins of
  `spec/drand-chains.json` pass the load checks, here and in their compiled copy, while each
  pin broken on its own fails the check it breaks.
  """

  use ExUnit.Case, async: true

  alias Truestamp.Verify.{DrandVerify, JSON}
  alias Truestamp.Verify.Spec
  alias Truestamp.Verify.Spec.{Data, DrandChains}
  alias Truestamp.Verify.Test.Verification

  @corpus Verification.path("vectors/corpus/drand.json")
  @external_resource @corpus
  {:ok, cases} = @corpus |> File.read!() |> JSON.parse()
  @cases cases

  # Round 33,718,272 of drand testnet, as its relays serve it, from the corpus.
  @round 33_718_272
  @signature Enum.find_value(cases, &(&1["id"] == "pass-testnet-33718272" && &1["signature"]))

  defp testnet, do: DrandChains.chain("testnet")

  describe "verify/3, on the corpus of section 13.2" do
    test "holds real rounds of both chains, and a refusal at each step that can refuse" do
      assert length(@cases) == 22
      passing = for %{"verify" => "pass", "network" => network} <- @cases, do: network
      assert Enum.sort(Enum.uniq(passing)) == ["mainnet", "testnet"]
      steps = for %{"verify" => "fail", "step" => step} <- @cases, uniq: true, do: step
      assert Enum.sort(steps) == [2, 3, 4, 5, 7]
    end

    for %{"id" => id} = kase <- cases do
      @kase kase
      test "case #{id}" do
        %{"network" => network, "round" => round, "signature" => signature} = @kase
        chain = DrandChains.chain(network)

        expected =
          case @kase do
            %{"verify" => "pass"} -> :ok
            %{"verify" => "fail", "step" => step} -> {:error, step}
          end

        assert DrandVerify.verify(chain, round, signature) == expected, @kase["about"]
      end
    end
  end

  describe "verify/3, beyond the corpus" do
    test "step 1 refuses anything but 96 lowercase hex characters" do
      for signature <- [
            nil,
            7,
            "",
            String.upcase(@signature),
            binary_part(@signature, 0, 94),
            @signature <> "00",
            String.duplicate("g", 96)
          ] do
        assert DrandVerify.verify(testnet(), @round, signature) == {:error, 1}, inspect(signature)
      end
    end

    test "step 6 refuses a value that is no round of drand, after step 5 has passed" do
      for round <- [0, -1, 0x10000000000000000, "33718272", 1.0, nil] do
        assert DrandVerify.verify(testnet(), round, @signature) == {:error, 6}, inspect(round)
      end

      # The largest round drand has is a round, whose message is signed by no node.
      assert DrandVerify.verify(testnet(), 0xFFFFFFFFFFFFFFFF, @signature) == {:error, 7}
    end

    test "step 5 comes before step 6: a point outside G1 fails at 5 whatever the round" do
      torsion = Enum.find_value(@cases, &(&1["id"] == "step_5-torsion" && &1["signature"]))

      for round <- [0, @round] do
        assert DrandVerify.verify(testnet(), round, torsion) == {:error, 5}
      end
    end

    test "the round's own signature verifies under its chain's key alone" do
      assert DrandVerify.verify(testnet(), @round, @signature) == :ok
      assert DrandVerify.verify(DrandChains.chain("mainnet"), @round, @signature) == {:error, 7}
    end
  end

  test "round_time/2 is genesis_time + (round - 1) x period, in Unix seconds" do
    assert DrandVerify.round_time(testnet(), 1) == 1_689_232_296
    seconds = DrandVerify.round_time(testnet(), @round)
    assert DateTime.from_unix!(seconds) == ~U[2026-09-26 01:45:09Z]
  end

  describe "the load checks of the pins" do
    test "the compiled chains are the pins' own, after the load checks, one per drand network" do
      assert DrandChains.networks() == Enum.sort(Map.fetch!(Spec.networks(), "drand"))
      assert DrandChains.pins() == Data.read!("drand-chains.json")

      for {network, pins} <- DrandChains.pins() do
        assert DrandVerify.load(pins) == {:ok, DrandChains.chain(network)}
      end
    end

    # SPEC.md 6.5: the compiled copy, checked again in a test of its own: drand's chain hash
    # recomputed from the compiled values, and the scheme and period.
    test "the compiled copy passes them again, and is the chain drand publishes" do
      for network <- DrandChains.networks() do
        chain = DrandChains.chain(network)
        assert chain.scheme == "bls-unchained-g1-rfc9380"
        assert chain.period >= 1

        preimage =
          <<chain.period::unsigned-big-32, chain.genesis_time::signed-big-64>> <>
            chain.public_key <> chain.genesis_seed <> chain.beacon_id

        assert :crypto.hash(:sha256, preimage) == chain.chain_hash
        assert byte_size(chain.public_key) == 96
      end

      assert DrandChains.chain("mainnet") == Drand.Chains.quicknet()
      assert DrandChains.chain("testnet") == Drand.Chains.testnet_quicknet()
    end

    test "each pin broken on its own fails the check it breaks" do
      pins = DrandChains.pins()["testnet"]

      for {broken, check} <- [
            {Map.delete(pins, "beacon_id"), :members},
            {Map.put(pins, "relay", "https://x.test"), :members},
            {Map.put(pins, "scheme", "pedersen-bls-chained"), :scheme},
            {Map.put(pins, "period", 0), :period},
            {Map.put(pins, "period", 0x100000000), :period},
            {Map.put(pins, "period", "3"), :period},
            {Map.put(pins, "genesis_time", 0x8000000000000000), :genesis_time},
            {Map.put(pins, "genesis_time", 1.5), :genesis_time},
            {Map.update!(pins, "public_key", &String.upcase/1), :public_key},
            {Map.update!(pins, "public_key", &binary_part(&1, 0, 190)), :public_key},
            {Map.put(pins, "public_key", 1), :public_key},
            {Map.update!(pins, "genesis_seed", &("zz" <> binary_part(&1, 2, 62))), :genesis_seed},
            {Map.update!(pins, "chain_hash", &binary_part(&1, 0, 62)), :chain_hash},
            {Map.put(pins, "beacon_id", ""), :beacon_id},
            {Map.put(pins, "beacon_id", "quick net"), :beacon_id},
            {Map.put(pins, "beacon_id", nil), :beacon_id},
            {Map.put(pins, "beacon_id", "quicknet"), :chain_hash},
            {Map.put(pins, "period", 30), :chain_hash},
            {Map.put(pins, "chain_hash", DrandChains.pins()["mainnet"]["chain_hash"]),
             :chain_hash}
          ] do
        assert DrandVerify.load(broken) == {:error, check}, inspect({broken, check})
      end

      assert DrandVerify.load(["not", "a", "map"]) == {:error, :members}
    end

    test "a public_key that is no point of G2 fails, even under a chain hash made for it" do
      pins = DrandChains.pins()["testnet"]

      # The identity, and a key with one bit flipped, each with its chain hash recomputed.
      identity = "c0" <> String.duplicate("00", 95)
      <<first::binary-190, last::binary-2>> = pins["public_key"]
      flipped = first <> if(last == "da", do: "db", else: "da")

      for key <- [identity, flipped] do
        rehashed = rehash(Map.put(pins, "public_key", key))
        assert DrandVerify.load(rehashed) == {:error, :public_key}, key
      end

      # The recomputed hash of the pins as they are is their own.
      assert rehash(pins) == pins
    end
  end

  defp rehash(pins) do
    preimage =
      <<pins["period"]::unsigned-big-32, pins["genesis_time"]::signed-big-64>> <>
        Base.decode16!(pins["public_key"], case: :lower) <>
        Base.decode16!(pins["genesis_seed"], case: :lower) <> pins["beacon_id"]

    Map.put(pins, "chain_hash", :sha256 |> :crypto.hash(preimage) |> Base.encode16(case: :lower))
  end
end
