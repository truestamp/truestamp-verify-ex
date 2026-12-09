# Copyright (c) 2026 Truestamp, Inc.
# SPDX-License-Identifier: Apache-2.0

defmodule Truestamp.Verify.RFC8785Test do
  # JCS (RFC 8785) is the rfc8785 package's. These tests hold it to the corpus pairs of
  # vectors/corpus/jcs/, and hold the reader and it to each other over the value profile of
  # SPEC.md 10.1: JCS(v) parses back to v, and each value the reader refuses because JCS
  # would lose it, or refuse it, is one rfc8785 writes as another value, or refuses.
  use ExUnit.Case, async: true

  alias Truestamp.Verify.JSON

  @root Truestamp.Verify.Test.Verification.root()
  @inputs @root |> Path.join("vectors/corpus/jcs/*.input.json") |> Path.wildcard() |> Enum.sort()
  for path <- Path.wildcard(Path.join(@root, "vectors/corpus/jcs/*")),
      do: @external_resource(path)

  defp decode!(text) do
    {:ok, value} = JSON.decode(text)
    value
  end

  describe "the corpus" do
    test "holds every pair SPEC.md 13.2 names" do
      names = Enum.map(@inputs, &Path.basename(&1, ".input.json"))

      for name <- ~w(rfc8785-example rfc8785-sorting rfc8785-numbers worked-example utf16-order) do
        assert name in names
      end

      for input <- @inputs do
        assert File.exists?(String.replace_suffix(input, ".input.json", ".output.json"))
      end
    end

    for input <- @inputs do
      @input input
      @output String.replace_suffix(input, ".input.json", ".output.json")

      test "#{Path.basename(input, ".input.json")}: JCS of the input's value is the output" do
        output = File.read!(@output)
        refute String.ends_with?(output, "\n")
        assert RFC8785.encode!(decode!(File.read!(@input))) == output
        # The output is canonical already, and parses back to the same value.
        assert RFC8785.encode!(decode!(output)) == output
        assert decode!(output) == decode!(File.read!(@input))
      end
    end
  end

  describe "the edges of the value profile" do
    test "JCS writes -0 as 0, which is why J5 refuses a number whose value is -0" do
      assert RFC8785.encode!(-0.0) == "0"
      assert JSON.parse("-0") == {:error, {:malformed_json, :number}}
    end

    test "JCS refuses a noncharacter, which J3 refuses too" do
      for text <- ["\u{FFFE}", "a\u{FDD0}", "\u{10FFFF}"] do
        assert {:error, %RFC8785.EncodeError{reason: :invalid_string}} = RFC8785.encode(text)
        assert {:error, %RFC8785.EncodeError{}} = RFC8785.encode(%{text => 1})
      end

      assert JSON.parse(~s("\\ufffe")) == {:error, {:malformed_json, :noncharacter}}
    end

    test "JCS refuses an integer no binary64 value holds, which J5 never gives" do
      assert {:error, %RFC8785.EncodeError{reason: :integer_unrepresentable}} =
               RFC8785.encode(9_007_199_254_740_993)

      assert JSON.parse("9007199254740993") == {:error, {:malformed_json, :number}}
    end
  end

  describe "the parse round trip of section 10.1" do
    test "JCS(v) parses back to v, for random values within the profile" do
      :rand.seed(:exsss, {4, 5, 6})

      for _ <- 1..300 do
        value = random_value(4)
        text = RFC8785.encode!(value)
        assert JSON.decode(text) === {:ok, value}
        assert RFC8785.encode!(decode!(text)) == text
      end
    end
  end

  @alphabet [
    "a",
    "Z",
    "0",
    " ",
    "\"",
    "\\",
    "\n",
    "\u0001",
    "\u007f",
    "\u{E9}",
    "\u{2028}",
    "\u{1F600}",
    "\u{FF5A}"
  ]

  defp random_value(0), do: random_scalar()

  defp random_value(depth) do
    case :rand.uniform(4) do
      1 -> for _ <- 1..:rand.uniform(4), into: %{}, do: {random_string(), random_value(depth - 1)}
      2 -> for _ <- 1..:rand.uniform(4), do: random_value(depth - 1)
      _ -> random_scalar()
    end
  end

  defp random_scalar do
    case :rand.uniform(7) do
      1 -> nil
      2 -> :rand.uniform(2) == 1
      3 -> :rand.uniform(9_007_199_254_740_991) * Enum.random([1, -1])
      4 -> in_profile(:rand.uniform() * :math.pow(10, :rand.uniform(40) - 20))
      5 -> Enum.random([1.0e21, 1.0e300, -2.5e-300, 5.0e-324])
      _ -> random_string()
    end
  end

  # The term the parser gives for a binary64 value, or a fraction when J5 refuses it.
  defp in_profile(float) do
    cond do
      Float.floor(float) != float -> float
      abs(float) <= 9_007_199_254_740_991 -> trunc(float)
      abs(float) >= 1.0e21 -> float
      true -> 0.5
    end
  end

  defp random_string, do: Enum.map_join(1..:rand.uniform(6), fn _ -> Enum.random(@alphabet) end)
end
