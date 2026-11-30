# Copyright (c) 2026 Truestamp, Inc.
# SPDX-License-Identifier: Apache-2.0

defmodule Truestamp.Verify.Chains.DrandTest do
  @moduledoc """
  The drand check of DERIVE, SPEC.md section 10.2, step 9 (f), by the signature method of
  section 6.5: one check at the object's signature, under the key of the chain the run's
  drand entropy pin names, whose passing row gives the round time as a candidate for the
  submitted-after edge, resting on no read.
  """

  use ExUnit.Case, async: true

  alias Truestamp.Verify
  alias Truestamp.Verify.{AgentLines, Check, Edge, Report}
  alias Truestamp.Verify.Chains.Drand
  alias Truestamp.Verify.Messages.English
  alias Truestamp.Verify.Test.Verification

  @vectors Verification.vectors()
  @keyring Path.join(@vectors, "keyring.test.json")

  # Round 33,718,272 of drand testnet, the object of the sound entropy_drand proof.
  @signature "a0e29060d8362d6d49fdb4c925ff8e18150f02f507ac9a71b70e8df572957bb1" <>
               "6425753b7f95069f84e99d3731365fa7"
  @object %{
    "network" => "testnet",
    "payload" => %{"round" => 33_718_272, "signature" => @signature},
    "source" => "drand"
  }
  @testnet_hash "cc9c398442737cbd141526600919edd69f1d6f9b4adb67e4d912fbc64341a9a5"
  @mainnet_hash "52db9ba70e0cc0f6eaf7803dd07447a1f5477735fd3f661792ba94600c84e971"

  test "it is a networked entropy source, confirmed at DERIVE, carrying no time" do
    assert Drand.name() == "drand"
    assert Drand.networked?()
    assert Drand.entropy_times() == []
    assert Drand.confirmed_at() == :derive
    refute function_exported?(Drand, :entropy, 2)
  end

  test "a real round passes at its signature, with the round time as a candidate on no read" do
    at = ["witnesses", "entropy_drand"]
    assert [%Check{} = check] = Drand.object_checks(at, @object, "testnet")

    assert %Check{
             part: ["witnesses", "entropy_drand", "payload", "signature"],
             construction: "drand",
             inputs: [
               ["witnesses", "entropy_drand", "payload", "round"],
               ["witnesses", "entropy_drand", "payload", "signature"]
             ],
             declared: @signature,
             recomputed: nil,
             outcome: :pass,
             traced: false
           } = check

    assert check.values == %{
             "chain_hash" => @testnet_hash,
             "candidate" => %{
               "basis" => "drand_round_signed",
               "instant" => "2026-09-26T01:45:09Z"
             }
           }

    assert {:after, %Edge{} = edge} = check.candidate

    assert edge == %Edge{
             instant: ~U[2026-09-26 01:45:09Z],
             precision: :second,
             basis: "drand_round_signed",
             assumption:
               "fewer than a threshold of drand's nodes collude to sign a round before its time",
             part: "/witnesses/entropy_drand/payload/signature",
             source: nil,
             cached: false,
             fetched_at: nil,
             sources: [],
             signed_by: "drand testnet"
           }

    assert check.message ==
             {:drand_signature_pass,
              %{network: "testnet", part: "/witnesses/entropy_drand/payload/signature"}}
  end

  test "the key is the pin's, whatever the object's network says" do
    # The testnet round under the pin mainnet fails at the pairing check, step 7.
    [check] = Drand.object_checks(["subject", "entropy"], @object, "mainnet")
    assert check.outcome == {:fail, :drand_signature_invalid}
    assert check.candidate == {:after, nil}

    assert check.values == %{
             "chain_hash" => @mainnet_hash,
             "declared" => @signature,
             "step" => 7
           }

    assert check.message ==
             {:drand_signature_fail,
              %{network: "mainnet", part: "/subject/entropy/payload/signature", step: 7}}

    # And the same round, its network set to mainnet, passes under the pin testnet.
    [check] = Drand.object_checks([], %{@object | "network" => "mainnet"}, "testnet")
    assert check.outcome == :pass
  end

  test "an object a SHAPE stop let through is refused at its first failing step" do
    [check] = Drand.object_checks([], %{"payload" => %{"round" => 0}}, "testnet")
    assert check.values["step"] == 1
    assert check.values["declared"] == nil
  end

  test "its row's messages name the chain, and a failure its part and step" do
    assert English.message(:drand_signature_pass, %{network: "testnet"}) ==
             "The drand round's signature verifies under the pinned public key of drand " <>
               "testnet, so its round time is a candidate for the submitted-after edge."

    assert English.message(:drand_signature_fail, %{part: "/p", network: "mainnet", step: 5}) ==
             "The drand signature at /p fails step 5 of DrandVerify under the pinned public " <>
               "key of drand mainnet."
  end

  describe "in a run" do
    defp run(name, options \\ []) do
      {:ok, report} =
        Verify.verify_file(
          Path.join(@vectors, name),
          [environment: :test, trust: {:keyring_file, @keyring}] ++ options
        )

      report
    end

    test "offline, its DERIVE row gives the submitted-after edge, and SOURCES has no row" do
      report = run("positive/entropy_drand.proof.json")
      part = "/subject/entropy/payload/signature"

      assert [row] = Enum.filter(report.rows, &(&1.part == part))
      assert %{step: :derive, status: :pass, code: nil} = row
      assert row.values["construction"] == "drand"
      assert Enum.filter(report.rows, &(&1.step == :sources)) == []

      assert %Edge{basis: "drand_round_signed", part: ^part} = report.submitted_after
      assert report.submitted_before == nil
      assert report.window == :not_established

      assert Report.to_map(report)["submitted_after"] == %{
               "assumption" =>
                 "fewer than a threshold of drand's nodes collude to sign a round before its time",
               "basis" => "drand_round_signed",
               "cached" => false,
               "fetched_at" => nil,
               "instant" => "2026-09-26T01:45:09Z",
               "part" => part,
               "source" => nil,
               "sources" => []
             }

      window = Enum.find(report.rows, &(&1.step == :window))
      assert window.values["edges"]["submitted_after"]["basis"] == "drand_round_signed"
      refute Map.has_key?(window.values["absent"], "submitted_after")
    end

    test "a refused signature fails DERIVE with drand_signature_invalid, and closes the gate" do
      report = run("negative/drand-torsion-witness.proof.json")
      part = "/witnesses/entropy_drand/payload/signature"

      assert [%{step: :derive, status: :fail, code: :drand_signature_invalid} = row] =
               Enum.filter(report.rows, &(&1.part == part))

      assert row.values["step"] == 5
      assert report.label == :failed
      assert report.code == :drand_signature_invalid
      assert report.submitted_after == nil
    end

    test "the agent lines give each drand signature as valid or invalid, from its row" do
      for {proof, at, validity} <- [
            {"positive/entropy_drand.proof.json", "/subject/entropy", "valid"},
            {"positive/beacon.proof.json", "/observations/entropy_drand/entropy", "valid"},
            {"negative/drand-flipped_bit-witness.proof.json", "/witnesses/entropy_drand",
             "invalid"}
          ] do
        run = %{
          "environment" => "test",
          "id" => proof,
          "keyring" => "keyring.test.json",
          "proof" => proof
        }

        assert {:ok, lines} = AgentLines.lines(run, @vectors)
        line = "/proof#{at}/payload/signature #{validity}"
        assert line in lines, proof
        # A signature line, after the handover lines, and no hash line.
        assert Enum.count(lines, &String.contains?(&1, "/payload/signature")) == 1

        assert Enum.find_index(lines, &(&1 == line)) <
                 Enum.find_index(lines, &(&1 =~ ~r/^keyring /))
      end
    end
  end
end
