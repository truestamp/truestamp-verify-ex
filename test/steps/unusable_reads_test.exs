# Copyright (c) 2026 Truestamp, Inc.
# SPDX-License-Identifier: Apache-2.0

defmodule Truestamp.Verify.Steps.UnusableReadsTest do
  @moduledoc """
  Each place a chain's rule judges a found answer unusable (SPEC.md section 10.4), in a
  row of a run (`Truestamp.Verify.Steps.Reads.row/6`), behind a reader that caches: the
  answer lacks the field the rule uses, and its reader marks it cached, with an old time.
  The outcome is `skip source_unreachable`; the read is written `cached` false, stamped by
  the verifier's clock within the row, and it settles the outcome; and the run keeps no
  answer of it, so the same read in a later row reaches the reader again.

  A cached found answer of the Bitcoin tip or the Stellar root is refused before any rule
  sees it (a live read, section 10.4), so the reader marks those answers live, with an old
  time.

  Each test kills the mutant that, at its place, ends the rule with a plain
  `skip source_unreachable` instead of `Truestamp.Verify.Online.Rule.unusable/2`: the read
  is then written with its reader's meta, and the run keeps it.
  """

  use ExUnit.Case, async: true

  alias Truestamp.Verify.Chains.{Bitcoin, Nist, Stellar}
  alias Truestamp.Verify.{Config, Hash, JSON, Run, TrustRoot}
  alias Truestamp.Verify.Steps.Reads
  alias Truestamp.Verify.Test.{FakeReader, Verification}

  @cached_at ~U[2026-10-01 08:00:00Z]

  # An open run over `reader`, its frame holding one confirmed source, "fake", for `key`;
  # a NIST source has no identity read, so no identity meta.
  defp run(reader, {chain, _network} = key) do
    meta = if chain == "nist", do: nil, else: FakeReader.meta()

    %Run{
      config: Config.external!(environment: :test, trust: :keyless, reader: reader),
      keyring: nil,
      trust_root: %TrustRoot{kind: :none},
      external_gate: :open,
      frame: %{
        key => %{policy: :first, sources: [%{id: "fake", identity: :ok, identity_meta: meta}]}
      }
    }
  end

  # Two rows of `rule` on `key`, at `step` and `part`, over a reader holding `answers` and,
  # for the read `{kind, params}`, `unusable`, counting each time it is asked. Asserts the
  # first row is `skip source_unreachable` and settled by that read, written cached false
  # at a time within the row, and that the second row asks the reader again.
  defp judged_unusable(key, step, part, rule, answers, {kind, params}, unusable) do
    {_chain, network} = key
    asked = :counters.new(1, [])

    counted = fn ->
      :counters.add(asked, 1, 1)
      unusable
    end

    scripted =
      answers
      |> Map.new(fn {{kind, params}, answer} -> {{"fake", network, kind, params}, answer} end)
      |> Map.put({"fake", network, kind, params}, counted)

    run = run(FakeReader.new(scripted), key)

    started = DateTime.utc_now()
    {first, run} = Reads.row(run, step, part, key, rule, [])
    ended = DateTime.utc_now()

    assert {first.status, first.code} == {:skip, :source_unreachable}
    assert [%{"reads" => reads} = outcome] = first.values["outcomes"]

    read = List.last(reads)
    assert read["read"]["kind"] == Atom.to_string(kind)
    assert %{"outcome" => "found"} = read["answer"]
    assert read["cached"] == false
    {:ok, time, 0} = DateTime.from_iso8601(read["fetched_at"])
    assert DateTime.compare(time, started) != :lt and DateTime.compare(time, ended) != :gt
    assert {outcome["cached"], outcome["fetched_at"]} == {false, read["fetched_at"]}
    assert :counters.get(asked, 1) == 1

    {second, _run} = Reads.row(run, step, part, key, rule, [])
    assert {second.status, second.code} == {:skip, :source_unreachable}
    assert :counters.get(asked, 1) == 2

    read
  end

  defp cached(fields, options \\ []),
    do: FakeReader.found(fields, [cached: true, fetched_at: @cached_at] ++ options)

  describe "NIST" do
    @nist {"nist", nil}
    @output String.duplicate("AB", 64)
    @time_stamp "2026-09-26T01:48:00.000Z"
    @pulse %{"chainIndex" => 2, "pulseIndex" => 7}
    @nist_object %{
      "payload" => %{
        "pulse" => %{
          "chainIndex" => 2,
          "outputValue" => @output,
          "pulseIndex" => 7,
          "timeStamp" => @time_stamp,
          "version" => "2.0"
        }
      },
      "source" => "nist"
    }

    # Killed mutant: a plain skip where the NIST rule ends on a pulse it cannot compare.
    test "a pulse that lacks its outputValue" do
      read =
        judged_unusable(
          @nist,
          :sources,
          "/entropy/nist",
          &Nist.entropy(&1, @nist_object),
          %{},
          {:nist_pulse, @pulse},
          cached(%{"timeStamp" => @time_stamp})
        )

      refute Map.has_key?(read["answer"]["value"], "outputValue")
    end
  end

  describe "Bitcoin" do
    @bitcoin {"bitcoin", "regtest"}
    @finality 10

    {:ok, document} =
      "vectors/positive/item.proof.json" |> Verification.path() |> File.read!() |> JSON.parse()

    @entry document["proof"]["commitments"]["bitcoin"]
    @height @entry["height"]
    @header_hash @entry["header_hash"]
    @total_txs 5
    @block %{
      "hash" => @header_hash,
      "median_time_past" => 1_790_387_220,
      "transaction_count" => @total_txs
    }

    @genesis %{
      "header_hash" => String.duplicate("0a", 32),
      "height" => 0,
      "network" => "regtest"
    }

    @entropy_object %{
      "network" => "regtest",
      "payload" => %{
        "hash" => String.duplicate("1b", 32),
        "height" => 200,
        "time" => 1_790_387_100
      },
      "source" => "bitcoin"
    }

    defp tip(height), do: %{{:bitcoin_tip, %{}} => FakeReader.found(%{"height" => height})}

    defp commitment_rule, do: &Bitcoin.commitment(&1, @entry)

    # Killed mutant: a plain skip where the genesis rule ends on a block with no hash.
    test "the genesis block at its height that lacks its hash" do
      judged_unusable(
        @bitcoin,
        :chain,
        "/genesis/bitcoin",
        &Bitcoin.genesis(&1, @genesis),
        tip(@finality),
        {:bitcoin_block_at_height, %{"height" => 0}},
        cached(%{}, tip_height: @finality)
      )
    end

    # Killed mutant: a plain skip where the finality rule ends on a tip with no height.
    test "a tip that lacks its height, read live at an old time" do
      judged_unusable(
        @bitcoin,
        :chain,
        "/commitments/bitcoin",
        commitment_rule(),
        %{},
        {:bitcoin_tip, %{}},
        FakeReader.found(%{}, fetched_at: @cached_at)
      )
    end

    # Killed mutant: a plain skip where the rule of the block at the entry's height ends.
    test "the best-chain block at the entry's height that lacks its transaction count" do
      judged_unusable(
        @bitcoin,
        :chain,
        "/commitments/bitcoin",
        commitment_rule(),
        tip(@height + @finality),
        {:bitcoin_block_at_height, %{"height" => @height}},
        cached(Map.delete(@block, "transaction_count"), tip_height: @height + @finality)
      )
    end

    # Killed mutant: a plain skip for a candidate block with no median time past.
    test "the candidate block at height + 10 that lacks its median time past" do
      judged_unusable(
        @bitcoin,
        :chain,
        "/commitments/bitcoin",
        commitment_rule(),
        Map.put(
          tip(@height + @finality),
          {:bitcoin_block_at_height, %{"height" => @height}},
          FakeReader.found(@block)
        ),
        {:bitcoin_block_at_height, %{"height" => @height + @finality}},
        cached(Map.delete(@block, "median_time_past"), tip_height: @height + 2 * @finality)
      )
    end

    # Killed mutant: a plain skip for an entropy block with no median time past.
    test "an entropy block that lacks its median time past" do
      judged_unusable(
        @bitcoin,
        :sources,
        "/witnesses/entropy_bitcoin",
        &Bitcoin.entropy(&1, @entropy_object),
        %{},
        {:bitcoin_block, %{"hash" => @entropy_object["payload"]["hash"]}},
        cached(%{"height" => 200, "time" => 1_790_387_100})
      )
    end
  end

  describe "Stellar" do
    @stellar {"stellar", "testnet"}
    @record %{"leaf_count" => 1, "merkle_root" => String.duplicate("ab", 32)}
    @tx String.duplicate("cd", 32)
    @stellar_entry %{
      "epoch" => %{"record" => @record},
      "ledger" => 1000,
      "network" => "testnet",
      "transaction_hash" => @tx
    }
    @transaction %{
      "ledger" => 1000,
      "memo" => Hash.hash_hex(:epoch_hash, @record),
      "memo_type" => "hash",
      "successful" => true
    }
    @ledger %{"closed_at" => "2026-09-26T01:48:30Z", "hash" => String.duplicate("ef", 32)}
    @stellar_object %{
      "network" => "testnet",
      "payload" => Map.put(@ledger, "sequence", 900),
      "source" => "stellar"
    }

    defp stellar_commitment, do: &Stellar.commitment(&1, @stellar_entry)
    defp transaction(answer), do: %{{:stellar_transaction, %{"hash" => @tx}} => answer}

    # Killed mutant: a plain skip where the transaction rule ends on one with no ledger.
    test "a transaction that lacks its ledger" do
      judged_unusable(
        @stellar,
        :chain,
        "/commitments/stellar",
        stellar_commitment(),
        %{},
        {:stellar_transaction, %{"hash" => @tx}},
        cached(Map.delete(@transaction, "ledger"))
      )
    end

    # Killed mutant: a plain skip where the candidate rule ends on a ledger with no closed_at.
    test "the candidate ledger that lacks its closed_at" do
      judged_unusable(
        @stellar,
        :chain,
        "/commitments/stellar",
        stellar_commitment(),
        transaction(FakeReader.found(@transaction)),
        {:stellar_ledger, %{"sequence" => 1000}},
        cached(Map.delete(@ledger, "closed_at"))
      )
    end

    # Killed mutant: a plain skip where the root rule ends on a root with no elder.
    test "the root, read for a transaction not found, that lacks its elder, read live" do
      judged_unusable(
        @stellar,
        :chain,
        "/commitments/stellar",
        stellar_commitment(),
        transaction(FakeReader.not_found()),
        {:stellar_root, %{}},
        FakeReader.found(%{"latest" => 5000}, fetched_at: @cached_at)
      )
    end

    # Killed mutant: a plain skip where the entropy rule ends on a ledger with no hash.
    test "an entropy ledger that lacks its hash" do
      judged_unusable(
        @stellar,
        :sources,
        "/witnesses/entropy_stellar",
        &Stellar.entropy(&1, @stellar_object),
        %{},
        {:stellar_ledger, %{"sequence" => 900}},
        cached(Map.delete(@ledger, "hash"))
      )
    end
  end
end
