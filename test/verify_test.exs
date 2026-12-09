# Copyright (c) 2026 Truestamp, Inc.
# SPDX-License-Identifier: Apache-2.0

defmodule Truestamp.VerifyTest do
  @moduledoc """
  The public API, end to end: the results of `Truestamp.Verify.verify/2` and its kin, the two
  roles of SPEC.md section 8, the online run of section 10.4 beyond the shared cases, and
  `apply_expected_hash/2`.
  """

  use ExUnit.Case, async: true

  alias Truestamp.Verify
  alias Truestamp.Verify.{Config, Edge, Fault, Keyring, ReadError, Rejection, Report, Row}
  alias Truestamp.Verify.KeyringSources
  alias Truestamp.Verify.Readers.Replay
  alias Truestamp.Verify.Spec.Constructions
  alias Truestamp.Verify.Test.{Cases, FakeReader, Signing, StrictJSON, Verification}

  @item Verification.path("vectors/positive/item.proof.json")
  @keyring Verification.path("vectors/keyring.test.json")
  @replay Verification.path("vectors/corpus/replay/window-established.json")
  @test_pins %{
    commitment: %{"bitcoin" => "regtest", "stellar" => "testnet"},
    entropy: %{"bitcoin" => "regtest", "drand" => "testnet", "stellar" => "testnet"}
  }

  defp vector_options(extra \\ []),
    do: [environment: :test, trust: {:keyring_file, @keyring}] ++ extra

  defp codes(%Report{rows: rows}, step),
    do: for(%Row{step: ^step} = row <- rows, do: {row.status, row.code})

  describe "the results" do
    test "a sound vector offline: supplied-keyring, its rows, its trace and no window" do
      assert {:ok, %Report{} = report} = Verify.verify_file(@item, vector_options())
      assert report.label == :supplied_keyring
      assert report.environment == :test
      assert report.type == "item"
      assert report.window == :not_established
      assert report.submitted_before == nil
      assert "keyring:" <> _digest = report.attribution
      assert report.trust_root.kind == :supplied_keyring
      assert length(report.trace) > 10
      refute Verify.verified?(report)
      assert Report.failures(report) == []
    end

    test "bytes and a file give the same report" do
      {:ok, from_file} = Verify.verify_file(@item, vector_options())
      {:ok, from_bytes} = Verify.verify(File.read!(@item), vector_options())
      assert Report.to_map(from_file) == Report.to_map(from_bytes)
    end

    test "a bare rejection, an unreadable file, and the bang forms" do
      assert {:error, %Rejection{code: :malformed_json, sub_reason: :syntax}} =
               Verify.verify("{", vector_options())

      assert {:error, %ReadError{path: "/nonexistent"}} =
               Verify.verify_file("/nonexistent", vector_options())

      assert_raise Rejection, fn -> Verify.verify!("{", vector_options()) end
      assert_raise ReadError, fn -> Verify.verify_file!("/nonexistent", vector_options()) end
      assert %Report{} = Verify.verify!(File.read!(@item), vector_options())
      assert %Report{} = Verify.verify_file!(@item, vector_options())
    end

    test "an invalid option raises, as a caller's defect" do
      assert_raise ArgumentError, fn -> Verify.verify("{}", environment: :nowhere) end
      assert_raise ArgumentError, fn -> Verify.verify("{}", bogus: 1) end
    end

    test "a fault before steps 0 to 3 passed gives no report" do
      defmodule FaultyMessages do
        @behaviour Truestamp.Verify.Messages
        @impl true
        def message(:configuration_pass, _assigns), do: raise("boom")
        def message(_id, _assigns), do: nil
      end

      assert {:error, %Fault{kind: :error} = fault} =
               Verify.verify("{}", messages: FaultyMessages)

      assert fault.message =~ "boom"
      assert_raise Fault, fn -> Verify.verify!("{}", messages: FaultyMessages) end
    end

    test "a run cut short with :until has the rows up to that step and no label" do
      {:ok, report} = Verify.verify_file(@item, vector_options(until: :derive))
      assert report.label == nil
      assert List.last(report.rows).step == :derive
      assert_raise ArgumentError, fn -> Verify.apply_expected_hash(report, "00") end

      assert_raise ArgumentError, fn ->
        Verify.verify_file(@item, vector_options(until: :verdict))
      end
    end
  end

  # The regression of truestamp-verification 4ae4d527, which dropped the genesis text from
  # spec/constructions/: every proof Truestamp issued under it, before drand became an entropy
  # source, failed construction_mismatch at SHAPE. A text is only ever added (SPEC.md 7.2).
  describe "a proof issued under the genesis constructions text (section 7.3)" do
    @genesis_text "c0d70826d7501d5089184d1947bad3dcc33c3172269d425f16fc0025ed07df49"
    @drand_text "cc0cc252b89ae7bceb9c8a69b42544b828e4f0171ffe2868641d1e0e09bef377"
    @current_text "032062aec02be55f4fdf00a6fe9d07c4dbef8dcf472f13981220f85549b159f5"
    @sound Verification.path("vectors/positive/item-genesis-witness.proof.json")
    @sound_trace Verification.path("vectors/positive/item-genesis-witness.trace.json")

    defp genesis_proof(mode),
      do:
        Verification.path(
          "vectors/negative/sameness-#{mode}_c0d70826-item-genesis-witness.proof.json"
        )

    test "CONSTRUCTIONS_ACCEPTED holds the genesis text, the drand text and the current one" do
      assert Constructions.accepted() == Enum.sort([@genesis_text, @drand_text, @current_text])
      assert Constructions.accepted?(@genesis_text)
      assert Constructions.accepted?(@drand_text)
      assert Constructions.accepted?(@current_text)
      refute Constructions.accepted?(String.duplicate("0", 64))
    end

    test "verifies as the sound proof does when it carries the text in full" do
      path = genesis_proof("text")
      text = File.read!(path) |> JSON.decode!() |> get_in(["proof", "constructions"])

      assert :sha256 |> :crypto.hash(RFC8785.encode!(text)) |> Base.encode16(case: :lower) ==
               @genesis_text

      assert {:ok, report} = Verify.verify_file(path, vector_options())
      assert {:ok, sound} = Verify.verify_file(@sound, vector_options())
      assert report.label == :supplied_keyring
      assert Report.failures(report) == []
      assert Report.reduce(report, true) == Report.reduce(sound, true)
      assert Report.trace_json(report) == File.read!(@sound_trace)
    end

    test "verifies as the sound proof does when it carries the text by reference" do
      path = genesis_proof("reference")
      reference = File.read!(path) |> JSON.decode!() |> get_in(["proof", "constructions"])

      assert reference ==
               "https://www.truestamp.com/.well-known/constructions-#{@genesis_text}.json"

      assert {:ok, report} = Verify.verify_file(path, vector_options())
      assert {:ok, sound} = Verify.verify_file(@sound, vector_options())
      assert report.label == :supplied_keyring
      assert Report.failures(report) == []
      assert Report.reduce(report) == Report.reduce(sound)
    end
  end

  describe "Truestamp's own role (section 8.2)" do
    defp chain_key, do: Signing.public_key()

    defp internal(options) do
      Config.internal!([environment: :prod, networks: @test_pins] ++ options)
    end

    test "a verified key chain and an online run give verified, with both edges" do
      bytes = Signing.production_without_key_event("item")
      config = internal(key_chain: [chain_key()], reader: Replay.new!(@replay))
      assert {:ok, report} = Verify.verify(bytes, config)
      assert report.label == :verified
      assert report.attribution == "truestamp"
      assert report.trust_root.kind == :key_chain
      assert report.window == :established
      assert %Edge{basis: "stellar_ledger_close_read"} = report.submitted_before
      assert %Edge{} = report.submitted_after
      assert Verify.verified?(report)
      assert codes(report, :chain) |> List.last() == {:pass, nil}
      assert Report.to_map(report)["verified"] == true
    end

    test "offline, the same run is internally consistent" do
      bytes = Signing.production_without_key_event("item")

      assert {:ok, %Report{label: :internally_consistent}} =
               Verify.verify(bytes, internal(key_chain: [chain_key()]))
    end

    test "an unverified key chain fails closed, whatever the key" do
      bytes = Signing.production_without_key_event("item")
      {:ok, report} = Verify.verify(bytes, internal(key_chain: :unavailable))
      assert report.label == :failed
      assert report.code == :keyring_unavailable
      assert report.attribution == "none"
    end

    test "a key outside the key chain fails key binding" do
      {:ok, report} =
        Verify.verify(
          Signing.production("item", 0x42),
          internal(key_chain: [Signing.public_key()])
        )

      assert report.code == :key_binding_failed
    end

    test "under test, a key chain of VECTOR_KEY verifies a vector, its key event committed" do
      config =
        Config.internal!(
          environment: :test,
          key_chain: [Keyring.vector_key()],
          reader: Replay.new!(@replay)
        )

      assert {:ok, %Report{label: :verified, attribution: "truestamp"} = report} =
               Verify.verify_file(@item, config)

      assert {:pass, nil} in codes(report, :chain)

      assert Enum.find(report.rows, &(&1.part == "/signing_key_event" and &1.step == :chain)).status ==
               :pass
    end

    test "no run under prod binds a non-production key, nor one outside test VECTOR_KEY (6.4)" do
      nonproduction = hd(Keyring.nonproduction_keys())
      vector_key = Keyring.vector_key()

      for keys <- [[chain_key(), nonproduction], [vector_key]] do
        assert {:error, %Rejection{code: :configuration_error, message: message}} =
                 Verify.verify(
                   Signing.production_without_key_event("item"),
                   internal(key_chain: keys)
                 )

        assert message =~ "fails a load check"
      end

      assert {:error, %Rejection{code: :configuration_error}} =
               Verify.verify(
                 Signing.production_without_key_event("item"),
                 Config.internal!(environment: :staging, key_chain: [vector_key])
               )

      assert {:ok, %Report{}} =
               Verify.verify_file(
                 @item,
                 Config.internal!(environment: :test, key_chain: [vector_key])
               )
    end
  end

  describe "the compiled pin and the staging key under prod (sections 6.4 and 8.3)" do
    @production_key "1hHbF5H5u8LiSp-nVMRb8duR2eGkOo5Q1JYfcmAtF28"
    @staging_key "sYfRKf1R_ILtfRv1KjBgk6F6kgIrXDfVbz3Pl-kgE2U"

    test "offline, the production key binds to the pin, and a proof carrying any other key fails KEY_BINDING" do
      # No one holds the production key's seed, so the document carries that key beside a
      # signature by another: KEY_BINDING passes, and SIGNATURE fails.
      signed = Signing.production_without_key_event("item")
      {:ok, document} = StrictJSON.decode(signed)
      carrying = put_in(document, ["signature", "public_key"], @production_key)

      {:ok, report} = Verify.verify(RFC8785.encode!(carrying))
      assert report.environment == :prod
      assert report.trust_root.kind == :compiled_pin
      assert report.trust_root.digest == Keyring.digest(Keyring.compiled_pin())
      assert {:pass, nil} in codes(report, :key_binding)
      assert report.code == :signature_invalid

      {:ok, other} = Verify.verify(signed)
      assert other.code == :key_binding_failed
      assert {:fail, :key_binding_failed} in codes(other, :key_binding)
    end

    test "a supplied keyring holding only the staging key is a configuration_error" do
      bytes =
        RFC8785.encode!(%{
          "keys" => [
            %{
              "active" => true,
              "key_id" => "0df0ebbb",
              "public_key" => @staging_key,
              "sequence" => 0
            }
          ],
          "version" => "1.0"
        })

      assert {:error,
              %Rejection{
                code: :configuration_error,
                reason: :keyring_refused,
                assigns: %{failure: :nonproduction_key},
                message: message
              }} =
               Verify.verify(Signing.production_without_key_event("item"),
                 trust: {:keyring, bytes}
               )

      assert message =~ Keyring.describe(:nonproduction_key)
    end
  end

  describe "the keyring read online (section 8.3)" do
    defmodule KeyringFromBytes do
      @behaviour Truestamp.Verify.KeyringSource
      @impl true
      def fetch({:bytes, bytes}),
        do: {:ok, {:bytes, bytes}, Keyring.truestamp_url(), FakeReader.meta()}

      def fetch({:at, location, bytes}), do: {:ok, {:bytes, bytes}, location, FakeReader.meta()}

      def fetch({:cached, bytes}),
        do: {:ok, {:bytes, bytes}, Keyring.truestamp_url(), FakeReader.meta(cached: true)}

      def fetch(:raise), do: raise("down")
      def fetch(:error), do: {:error, :timeout}
      def fetch(:other), do: {:ok, :nonsense, Keyring.truestamp_url(), FakeReader.meta()}
      def fetch(:no_location), do: {:ok, {:bytes, "{}"}, nil, FakeReader.meta()}
    end

    defp online_prod(source) do
      [
        networks: @test_pins,
        reader: Replay.new!(@replay),
        current_keyring: {KeyringFromBytes, source}
      ]
    end

    test "the current keyring governs an online run under prod, and binds the key it holds" do
      {:ok, report} =
        Verify.verify(
          Signing.production_without_key_event("item"),
          online_prod({:bytes, Signing.keyring()})
        )

      assert report.trust_root.kind == :current_keyring
      assert report.trust_root.location == "https://www.truestamp.com/.well-known/keyring.json"
      assert report.trust_root.digest =~ ~r/\A[0-9a-f]{64}\z/
      assert report.attribution == "truestamp"
      assert {:pass, nil} in codes(report, :key_binding)
    end

    test "a read that fails, for any reason, binds no key" do
      for source <- [
            {:bytes, "not json"},
            {:cached, Signing.keyring()},
            :raise,
            :error,
            :other,
            :no_location
          ] do
        {:ok, report} =
          Verify.verify(Signing.production_without_key_event("item"), online_prod(source))

        assert report.code == :keyring_unavailable, inspect(source)
        assert report.trust_root.kind == :current_keyring
      end
    end

    test "a current keyring read from anywhere but Truestamp's URL is a configuration_error" do
      source = {:at, "https://keys.example.net/.well-known/keyring.json", Signing.keyring()}

      assert {:error, %Rejection{code: :configuration_error, message: message}} =
               Verify.verify(Signing.production_without_key_event("item"), online_prod(source))

      assert message =~ "https://keys.example.net/.well-known/keyring.json"
      assert message =~ "{:keyring_source, source}"
    end

    test "a keyring read from another origin is a supplied keyring" do
      options = [
        environment: :test,
        networks: @test_pins,
        trust:
          {:keyring_source,
           {KeyringFromBytes,
            {:at, "https://keys.example.net/.well-known/keyring.json", File.read!(@keyring)}}}
      ]

      {:ok, report} = Verify.verify_file(@item, options)
      assert report.trust_root.kind == :supplied_keyring
      assert report.label == :supplied_keyring

      {:ok, report} =
        Verify.verify_file(
          @item,
          Keyword.put(options, :trust, {:keyring_source, {KeyringFromBytes, :error}})
        )

      assert report.code == :keyring_unavailable
    end

    test "a replay's keyring has no bytes, so no digest" do
      {:ok, {Replay, state}} =
        Replay.new(
          Verification.path("vectors/corpus/replay/key_binding-unavailable-load_check.json")
        )

      assert {:ok, {:value, _keyring}, _url, _meta} =
               KeyringSources.Replay.fetch(
                 {state, "https://www.truestamp.com/.well-known/keyring.json"}
               )

      assert {:error, :not_in_replay} =
               KeyringSources.Replay.fetch({state, "https://other.test/keyring.json"})
    end
  end

  describe "the reads of an online run" do
    defp online(reader, extra \\ []),
      do: vector_options([networks: @test_pins, reader: reader] ++ extra)

    test "several sources under :all agree, and the edge rests on both" do
      reader =
        FakeReader.from_replay(@replay,
          sources: [:one, {:two, 2}],
          source_map: %{
            {"stellar", "testnet"} => {:ok, [:one, {:two, 2}], :all},
            {"bitcoin", "regtest"} => {:ok, [:one, {:two, 2}], :all},
            {"nist", nil} => {:ok, [:one], :first}
          }
        )

      {:ok, report} = Verify.verify_file(@item, online(reader))
      assert report.label == :supplied_keyring
      assert length(report.submitted_before.sources) == 2
      assert length(Report.to_map(report)["submitted_before"]["sources"]) == 2
      stellar = Enum.find(report.rows, &(&1.part == "/commitments/stellar"))
      assert %{"policy" => "all", "required" => 2} = stellar.values

      assert Enum.map(stellar.values["outcomes"], & &1["source"]) == ["one", "{:two, 2}"]
    end

    test "a reader with no NIST source leaves each NIST row unreachable" do
      reader = FakeReader.from_replay(@replay, source_map: %{{"nist", nil} => {:error, :none}})
      {:ok, report} = Verify.verify_file(@item, online(reader))
      nist = Enum.find(report.rows, &(&1.part == "/witnesses/entropy_nist"))
      assert {nist.status, nist.code} == {:skip, :source_unreachable}
    end

    test "a reader whose sources raise is configuration_error" do
      defmodule RaisingSources do
        @behaviour Truestamp.Verify.Reader
        @impl true
        def sources(_state, _chain, _network), do: raise("no")
        @impl true
        def read(_state, _source, _network, _kind, _params), do: {:error, :none}
      end

      assert {:error, %Rejection{code: :configuration_error}} =
               Verify.verify_file(@item, online({RaisingSources, nil}))
    end

    test "an identity that is not found, or unusable, leaves its source's rows unreachable" do
      for answer <- [FakeReader.not_found(), FakeReader.found(%{"network_passphrase" => 7})] do
        reader = FakeReader.from_replay(@replay, overrides: %{{:stellar_identity, %{}} => answer})
        {:ok, report} = Verify.verify_file(@item, online(reader))
        stellar = Enum.find(report.rows, &(&1.part == "/commitments/stellar"))
        assert {stellar.status, stellar.code} == {:skip, :source_unreachable}
        assert %{"policy" => "first", "required" => 1, "outcomes" => [outcome]} = stellar.values
        assert %{"status" => "skip", "code" => "source_unreachable", "reads" => []} = outcome
        assert [%{"identity" => _why, "source" => "fake"}] = stellar.values["notes"]
      end
    end

    test "a deadline of 0 leaves every read unreachable, and the window not established" do
      {:ok, report} = Verify.verify_file(@item, online(Replay.new!(@replay), deadline: 0))
      assert report.window == :not_established
      assert {:skip, :source_unreachable} in codes(report, :chain)
      assert {:info, :window_not_established} in codes(report, :window)
    end

    test "an online run whose reads fail before CHAIN reads nothing: prior_failure" do
      reader = Replay.new!(@replay)
      {:ok, report} = Verify.verify_file(@item, online(reader, expected_hash: "00"))
      assert report.label == :failed
      assert report.code == :expected_hash_mismatch
      assert report.submitted_before == nil
    end
  end

  describe "apply_expected_hash/2" do
    # The verifier's clock stamps the `fetched_at` of a read that gave no answer, and of an
    # outcome such a read settled (SPEC.md section 10.4, what a row read), so two runs of one
    # case differ there and nowhere else: each `fetched_at` but the one the replay stamps on
    # every answer it gives is written "clock".
    defp unclocked(map, options) do
      stamp =
        case options[:reader] do
          {Replay, %Replay{fetched_at: fetched_at}} -> DateTime.to_iso8601(fetched_at)
          nil -> nil
        end

      clock(map, stamp)
    end

    defp clock(%{} = map, stamp) do
      Map.new(map, fn
        {"fetched_at", fetched_at} when fetched_at != stamp -> {"fetched_at", "clock"}
        {name, value} -> {name, clock(value, stamp)}
      end)
    end

    defp clock(list, stamp) when is_list(list), do: Enum.map(list, &clock(&1, stamp))
    defp clock(value, _stamp), do: value

    # Two runs of every case, which takes more than a minute on a CI runner under --cover.
    @tag timeout: 300_000
    test "gives the report a fresh run with that hash gives, on every case" do
      for kase <- Cases.all(), kase["expected"]["label"] do
        options = Cases.options(kase)
        path = Path.join(Cases.vectors(), kase["proof"])
        {:ok, without} = Verify.verify_file(path, Keyword.delete(options, :expected_hash))

        for hash <- [nil, "00", String.duplicate("a", 64), kase["config"]["expected_hash"]] do
          {:ok, fresh} = Verify.verify_file(path, Keyword.put(options, :expected_hash, hash))
          applied = Verify.apply_expected_hash(without, hash)

          assert unclocked(Report.to_map(applied), options) ==
                   unclocked(Report.to_map(fresh), options),
                 "#{kase["id"]} with #{inspect(hash)}"
        end
      end
    end
  end

  test "the report's JSON forms" do
    {:ok, report} = Verify.verify_file(@item, vector_options())
    map = Report.to_map(report)
    assert map["label"] == "supplied-keyring"
    refute Map.has_key?(map, "code")
    assert Report.to_json(report) |> String.ends_with?("}\n")

    assert Report.trace_json(report) ==
             File.read!(Verification.path("vectors/positive/item.trace.json"))

    refute inspect(report) =~ "__run__"

    {:ok, failed} = Verify.verify_file(@item, vector_options(expected_hash: "00"))
    assert Report.to_map(failed)["code"] == "expected_hash_mismatch"
    assert [%Row{code: :expected_hash_mismatch}] = Report.failures(failed)
  end
end
