# Copyright (c) 2026 Truestamp, Inc.
# SPDX-License-Identifier: Apache-2.0

defmodule Truestamp.Verify.Spec.ConstructionsTest do
  # The accepted constructions texts, spec/constructions/<d>.json (SPEC.md 7 and 9). Each file
  # holds a text's exact JCS bytes (spec_files_test.exs checks that form) and is named by their
  # SHA-256, the digest d that section 7.2 checks. One is the current text, which 7.3 prints;
  # the others are the earlier texts 7.3 names, accepted still, since a text is only ever
  # added. The describes after the files' are the checks section 7.3 asks of every
  # implementation's CI: each SHA-256(0xNN || ...) in every text names the registry's byte and
  # preimage, and the current text's set of rows is the spec's.
  use ExUnit.Case, async: true

  alias Truestamp.Verify.Test.StrictJSON

  @root Truestamp.Verify.Test.Verification.root()
  @spec_md Path.join(@root, "SPEC.md")
  @dir Path.join(@root, "spec/constructions")
  @files @dir |> Path.join("*") |> Path.wildcard(match_dot: true) |> Enum.sort()
  @external_resource @spec_md
  for file <- @files, do: @external_resource(file)

  # Every text Truestamp has issued proofs under. A text is never removed from
  # spec/constructions/ (SPEC.md 7.2 and 9), so each of these stays there; a later commit may
  # add another.
  @ever_accepted [
    "c0d70826d7501d5089184d1947bad3dcc33c3172269d425f16fc0025ed07df49",
    "cc0cc252b89ae7bceb9c8a69b42544b828e4f0171ffe2868641d1e0e09bef377",
    "032062aec02be55f4fdf00a6fe9d07c4dbef8dcf472f13981220f85549b159f5"
  ]

  defp spec_md, do: File.read!(@spec_md)

  defp read_json(path) do
    {:ok, value} = path |> File.read!() |> StrictJSON.decode()
    value
  end

  defp sha256_hex(bytes), do: :sha256 |> :crypto.hash(bytes) |> Base.encode16(case: :lower)

  defp integer(text), do: text |> String.replace(",", "") |> String.to_integer()

  # Section 7.3 as a whole, and the text it prints, parsed.
  defp section_7_3 do
    [_before, rest] = String.split(spec_md(), "\n### 7.3 The text\n", parts: 2)
    [section, _after] = String.split(rest, "\n### 7.4 ", parts: 2)
    [_prose, block] = String.split(section, "\n```json\n", parts: 2)
    [json, _prose] = String.split(block, "\n```\n", parts: 2)
    {:ok, text} = StrictJSON.decode(json)
    {section, text}
  end

  # "The current text: N rows, N octets under JCS, digest `d`", as {d, rows, octets}.
  defp current(section) do
    [rows, octets, digest] =
      Regex.run(
        ~r/The current text: (\d+) rows, ([\d,]+) octets under JCS, digest\s+`([0-9a-f]{64})`/,
        section,
        capture: :all_but_first
      )

    {digest, integer(rows), integer(octets)}
  end

  # The "Earlier texts" paragraph: each "digest `d`, has N rows and N octets under JCS", as
  # {d, rows, octets}.
  defp earlier(section) do
    [_before, paragraph] = String.split(section, "\n**Earlier texts.**", parts: 2)
    [paragraph | _after] = String.split(paragraph, "\n\n", parts: 2)

    for [digest, rows, octets] <-
          Regex.scan(
            ~r/digest\s+`([0-9a-f]{64})`,\s+has\s+(\d+)\s+rows\s+and\s+([\d,]+)\s+octets\s+under\s+JCS/,
            paragraph,
            capture: :all_but_first
          ),
        do: {digest, integer(rows), integer(octets)}
  end

  defp file(digest), do: Path.join(@dir, digest <> ".json")

  describe "the files" do
    test "are each named by the SHA-256 of their bytes" do
      for file <- @files do
        assert Path.basename(file) == sha256_hex(File.read!(file)) <> ".json", file
      end
    end

    test "hold the text 7.3 prints, under the digest, row count and size 7.3 states" do
      {section, text} = section_7_3()
      {digest, rows, octets} = current(section)

      jcs = RFC8785.encode!(text)
      assert sha256_hex(jcs) == digest
      assert map_size(text) == rows
      assert byte_size(jcs) == octets
      assert File.read!(file(digest)) == jcs
    end

    test "hold each earlier text 7.3 names, under the row count and size 7.3 states" do
      {section, _text} = section_7_3()
      earlier = earlier(section)
      assert earlier != []

      for {digest, rows, octets} <- earlier do
        bytes = File.read!(file(digest))
        text = read_json(file(digest))
        assert RFC8785.encode!(text) == bytes, digest
        assert map_size(text) == rows, digest
        assert byte_size(bytes) == octets, digest
      end
    end

    test "are the current text and the earlier ones, and keep every text ever accepted" do
      # CONSTRUCTIONS_ACCEPTED is the digests of these files (section 9): the current text
      # and every earlier one.
      {section, _text} = section_7_3()
      {current, _rows, _octets} = current(section)
      named = [current | for({digest, _, _} <- earlier(section), do: digest)]
      on_disk = Enum.map(@files, &Path.basename(&1, ".json"))

      assert Enum.sort(named) == on_disk
      assert Enum.uniq(named) == named

      assert @ever_accepted -- on_disk == [],
             "a text is never removed from spec/constructions/: restore #{inspect(@ever_accepted -- on_disk)}"
    end

    test "hold only printable ASCII values with no quote or backslash, as 7.3 says" do
      for file <- @files, {row, value} <- read_json(file) do
        assert value =~ ~r/\A[\x20\x21\x23-\x5b\x5d-\x7e]*\z/, "#{Path.basename(file)}: #{row}"
      end
    end

    test "save the octets 7.3 states in reference mode and with none" do
      {section, text} = section_7_3()

      [reference, none] =
        ~r/Reference mode saves\s+([\d,]+)\s+octets per proof, and\s+`none`\s+([\d,]+)\s+more/
        |> Regex.run(section, capture: :all_but_first)
        |> Enum.map(&integer/1)

      [template] =
        Regex.run(~r/the string `(https:[^`]+<d>\.json)`/, spec_md(), capture: :all_but_first)

      {digest, _rows, _octets} = current(section)
      url = JSON.encode!(String.replace(template, "<d>", digest))

      # In JCS(proof) the member is "constructions":VALUE, with one comma beside it.
      assert byte_size(RFC8785.encode!(text)) - byte_size(url) == reference
      assert byte_size(~s("constructions":) <> url <> ",") == none
    end
  end

  # How the text names the preimage of each prefixed hash, read from the text and SPEC.md 4.3
  # and not from prefixes.json: {row, preimage as the text writes it} =>
  # {the registry kind it computes, that kind's preimage as the registry writes it}. In a row
  # named for a record hash, `record` is that kind of record; the key_event the handover row
  # signs is a rotation event; `its 32 bytes` are public_key's; and `p` and `r` are the
  # sibling and the running hash of merkle_path, in the two orders of a node.
  @reading %{
    {"block_hash", "JCS(record)"} => {"block_hash", "JCS(block record)"},
    {"claims_hash", "JCS(claims)"} => {"claims_hash", "JCS(claims)"},
    {"entropy_hash", "JCS(entropy object)"} => {"entropy_hash", "JCS(entropy object)"},
    {"epoch_hash", "JCS(record)"} => {"epoch_hash", "JCS(epoch record)"},
    {"genesis", "JCS(metadata.genesis)"} =>
      {"genesis_previous_block_hash", "JCS(genesis object)"},
    {"handover", "JCS(the key_event without handover_signature)"} =>
      {"handover", "JCS(rotation event without handover_signature)"},
    {"item_hash", "JCS(record)"} => {"item_hash", "JCS(item record)"},
    {"key_event", "its 32 bytes"} => {"key_id", "the 32 key bytes; the hash cut to 4 bytes"},
    {"merkle_path", "start"} => {"merkle_leaf", "the 32 bytes of the leaf value"},
    {"merkle_path", "p || r"} =>
      {"merkle_node", "the 32 bytes of the left child, then of the right"},
    {"merkle_path", "r || p"} =>
      {"merkle_node", "the 32 bytes of the left child, then of the right"},
    {"observation_hash", "JCS(record)"} => {"observation_hash", "JCS(observation record)"},
    {"signature", "JCS(proof)"} => {"proof_hash", "JCS(proof)"}
  }

  describe "every SHA-256(0xNN || ...) in a text, the current one and each earlier one" do
    test "names the registry's byte and preimage" do
      # prefixes.json is SPEC.md 4.3's table, row for row (spec_files_test.exs).
      registry = read_json(Path.join(@root, "spec/prefixes.json"))

      for file <- @files do
        found = prefixed_hashes(read_json(file))

        assert found |> Enum.map(fn {row, _byte, preimage} -> {row, preimage} end) |> Enum.sort() ==
                 @reading |> Map.keys() |> Enum.sort(),
               "#{Path.basename(file)}: every prefixed hash is read once, and every reading is used"

        for {row, byte, preimage} <- found do
          {kind, registry_preimage} = Map.fetch!(@reading, {row, preimage})
          assert %{"byte" => ^byte, "hashed" => ^registry_preimage} = registry[kind], row
        end
      end
    end
  end

  describe "every spelling of SHA-256 in a text" do
    test "is SHA-256(0x, or Bitcoin's SHA-256d over a raw transaction or a header" do
      for file <- @files, {row, value} <- read_json(file) do
        for [spelling] <- Regex.scan(~r/SHA-?256d?\s*\(/i, value) do
          assert spelling in ["SHA-256(", "SHA-256d("], "#{row}: #{spelling}"
        end

        for [argument] <- Regex.scan(~r/SHA-256d\(([^)]*)\)/, value, capture: :all_but_first) do
          assert argument in ["raw_transaction", "header"], "#{row}: SHA-256d(#{argument})"
        end
      end
    end
  end

  # Every SHA-256(...) in a text, as {row, byte, preimage}. Each has the form
  # SHA-256(0xNN || P), with P read to the parenthesis that closes it.
  defp prefixed_hashes(text) do
    for {row, value} <- text, opened <- value |> String.split("SHA-256(") |> tl() do
      assert [_, byte, rest] = Regex.run(~r/\A(0x[0-9a-f]{2}) \|\| (.*)\z/s, opened), row
      {row, byte, closing(rest, 0, "")}
    end
  end

  defp closing(")" <> _rest, 0, acc), do: acc
  defp closing(")" <> rest, depth, acc), do: closing(rest, depth - 1, acc <> ")")
  defp closing("(" <> rest, depth, acc), do: closing(rest, depth + 1, acc <> "(")
  defp closing(<<char, rest::binary>>, depth, acc), do: closing(rest, depth, acc <> <<char>>)

  describe "the rows" do
    test "of the current text are the rows 7.3 prints" do
      # The current text only: an earlier text has the rows of its time (7.3, "Earlier
      # texts"), and the genesis text has no drand row.
      {section, text} = section_7_3()
      {digest, _rows, _octets} = current(section)
      listed = Map.keys(text)
      rows = digest |> file() |> read_json() |> Map.keys()
      assert {rows -- listed, listed -- rows} == {[], []}
    end

    test "include every row SPEC.md names as a row of 7.3" do
      {_section, text} = section_7_3()
      md = spec_md()

      # The "Row of 7.3" column of every table that has one.
      columns =
        for [_, body] <- Regex.scan(~r/^\|.* \| Row of 7\.3 \|\n\|[-|]+\|\n((?:\|.*\n)+)/m, md),
            line <- String.split(body, "\n", trim: true) do
          line |> String.split(" | ") |> List.last() |> String.trim_trailing("|") |> cell_name()
        end

      # "(row `X`)" and "the `X` row of section 7.3", and "the `X` row" inside section 7.
      [_before, section_7] = String.split(md, "\n## 7. Constructions\n", parts: 2)
      [section_7, _after] = String.split(section_7, "\n## 8. ", parts: 2)

      prose =
        for {pattern, source} <- [
              {~r/\(row `([a-z_]+)`\)/, md},
              {~r/`([a-z_]+)` row of section\s+7\.3/, md},
              {~r/`([a-z_]+)` row\b/, section_7}
            ],
            [_, row] <- Regex.scan(pattern, source),
            do: row

      assert columns != [] and prose != []
      assert Enum.uniq(columns ++ prose) -- Map.keys(text) == []
    end
  end

  defp cell_name(cell), do: cell |> String.trim() |> String.trim("`")
end
