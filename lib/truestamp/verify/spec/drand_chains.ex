# Copyright (c) 2026 Truestamp, Inc.
# SPDX-License-Identifier: Apache-2.0

defmodule Truestamp.Verify.Spec.DrandChains do
  @moduledoc """
  The drand chains of SPEC.md section 6.5, as compiled constants: one chain for each drand
  network, compiled from `spec/drand-chains.json`, whose pins are the only source of a
  drand chain's public key, `genesis_time` and `period` this library uses. Nothing in a
  document names a chain: a drand entropy object is checked under the chain the run's
  drand entropy pin names (section 10.2, step 9 (f)).

  The pins are loaded through the load checks of section 6.5 when this module compiles
  (`Truestamp.Verify.DrandVerify.load/1`), which is step 0's load of them (section 10.2):
  a pin that fails one stops the build, so no run starts with a chain that fails it. The
  networks must be exactly drand's networks of `spec/networks.json`. A test holds the
  compiled chains to the file, and makes the load checks again on them.
  """

  alias Truestamp.Verify.DrandVerify
  alias Truestamp.Verify.Spec
  alias Truestamp.Verify.Spec.Data

  @external_resource Data.path("drand-chains.json")
  @pins Data.read!("drand-chains.json")

  @chains Map.new(@pins, fn {network, pins} ->
            case DrandVerify.load(pins) do
              {:ok, chain} ->
                {network, chain}

              {:error, check} ->
                raise "spec/drand-chains.json: the #{network} pins fail the load check " <>
                        "#{check} of SPEC.md section 6.5"
            end
          end)

  if Enum.sort(Map.keys(@chains)) != Enum.sort(Map.fetch!(Spec.networks(), "drand")),
    do: raise("spec/drand-chains.json does not hold one chain for each drand network")

  @doc "The pins of `spec/drand-chains.json`, by network, as the file gives them."
  @spec pins() :: %{String.t() => map()}
  def pins, do: @pins

  @doc "The drand networks, sorted."
  @spec networks() :: [String.t()]
  def networks, do: @chains |> Map.keys() |> Enum.sort()

  @doc "The chain of the drand network `network`, loaded from its pins."
  @spec chain(String.t()) :: Drand.ChainInfo.t()
  def chain(network), do: Map.fetch!(@chains, network)
end
