# Copyright (c) 2026 Truestamp, Inc.
# SPDX-License-Identifier: Apache-2.0

defmodule Truestamp.Verify.Chains.Drand do
  @moduledoc """
  drand, the League of Entropy's randomness beacon, as an entropy source
  (`Truestamp.Verify.EntropySource`). It is no commitment chain. Its entropy objects carry
  a `network`, which POLICY compares with the drand entropy pin, and a `payload` of `round`
  and `signature`: one round of the chain that pin names.

  **The signature method** (SPEC.md section 6.5), the one this library uses. Each drand
  object is confirmed at DERIVE (section 10.2, step 9 (f)), offline and online alike, and
  never read: SOURCES makes no drand read and gives a drand object no row, and step 0
  needs no drand source.

  | Check | Part | Code | Row of 7.3 |
  |---|---|---|---|
  | DrandVerify(K_d, `round`, `signature`) passes, K_d the public key of the chain the run's drand entropy pin names, whatever the object's `network` says | the object's `payload/signature` | `drand_signature_invalid` | `drand` |

  The chain comes only from the pins (`Truestamp.Verify.Spec.DrandChains`), and the check
  is `Truestamp.Verify.DrandVerify.verify/3`. Its part is a PREIMAGE value, so the check
  gives no trace row. The row's `values` give the chain's hash, and, when it passes, its
  candidate `{basis, instant}`, and when it fails, the declared `signature` and the step of
  DrandVerify that refused it.

  **The candidate.** A check that passes gives the round time T(`round`) = `genesis_time` +
  (`round` - 1) x `period`, computed from the pins, as its candidate for the
  submitted-after edge (section 11.2), at a second's precision, with the basis
  `drand_round_signed`. It rests on no read, so it holds offline too: an offline run can
  establish the submitted-after edge, never the submitted-before edge.
  """

  @behaviour Truestamp.Verify.Chains.Member
  @behaviour Truestamp.Verify.EntropySource

  alias Truestamp.Verify.{Check, DrandVerify, Edge, Layout}
  alias Truestamp.Verify.JSON.Pointer
  alias Truestamp.Verify.Spec.DrandChains

  @basis "drand_round_signed"

  @impl Truestamp.Verify.Chains.Member
  def name, do: "drand"

  @impl true
  def networked?, do: true

  @impl true
  def entropy_times, do: []

  @impl true
  def confirmed_at, do: :derive

  @impl true
  def object_checks(at, object, network) do
    chain = DrandChains.chain(network)
    round_at = at ++ ["payload", "round"]
    part = at ++ ["payload", "signature"]
    round = Layout.get(object, ["payload", "round"])
    signature = Layout.get(object, ["payload", "signature"])
    chain_hash = Base.encode16(chain.chain_hash, case: :lower)
    assigns = %{network: network, part: Pointer.encode(part)}

    {outcome, values, candidate, message} =
      case DrandVerify.verify(chain, round, signature) do
        :ok ->
          edge = edge(DrandVerify.round_time(chain, round), part, network)
          candidate = %{"basis" => @basis, "instant" => Edge.instant_string(edge)}

          {:pass, %{"candidate" => candidate, "chain_hash" => chain_hash}, edge,
           {:drand_signature_pass, assigns}}

        {:error, step} ->
          {{:fail, :drand_signature_invalid},
           %{"chain_hash" => chain_hash, "declared" => signature, "step" => step}, nil,
           {:drand_signature_fail, Map.put(assigns, :step, step)}}
      end

    [
      %Check{
        part: part,
        construction: "drand",
        inputs: [round_at, part],
        declared: signature,
        outcome: outcome,
        traced: false,
        values: values,
        candidate: {:after, candidate},
        message: message
      }
    ]
  end

  defp edge(seconds, part, network) do
    %Edge{
      instant: DateTime.from_unix!(seconds),
      precision: :second,
      basis: @basis,
      assumption: Edge.assumption(@basis, :after),
      part: Pointer.encode(part),
      source: nil,
      cached: false,
      fetched_at: nil,
      signed_by: "drand " <> network
    }
  end
end
