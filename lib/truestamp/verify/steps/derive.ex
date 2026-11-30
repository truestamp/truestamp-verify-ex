# Copyright (c) 2026 Truestamp, Inc.
# SPDX-License-Identifier: Apache-2.0

defmodule Truestamp.Verify.Steps.Derive do
  @moduledoc """
  Step 9 of SPEC.md section 10.2, DERIVE, offline, in every run that reaches it, and the one
  engine of section 10.6 that every DERIVE check goes through.

  DERIVE recomputes each value that the constructions text (section 7.3) defines from the
  preimage P carries, compares it with the value P carries for it, checks every link
  (section 10.3), and checks each drand signature, by the signature method of section 6.5.
  It makes every check and does not stop at a failure. Its checks are, in this order:

  | Part of step 9 | Module |
  |---|---|
  | (a) subject hashes, (b) block nodes, (c) epochs | `Truestamp.Verify.Steps.Derive.Records` |
  | (b) each key event a block node carries (section 10.3) | `Truestamp.Verify.Steps.Derive.KeyEvents`, through `Records` |
  | (d) the evidence each commitment entry carries | its chain's `c:Truestamp.Verify.CommitmentChain.evidence_checks/2` (Bitcoin's) |
  | (e) LINK_INCLUSION, LINK_WITNESS, LINK_HEAD, LINK_KEY_EVENT, LINK_CHAIN_ORDER | `Truestamp.Verify.Steps.Derive.Links` |
  | (f) each entropy object of a source confirmed at DERIVE (drand's signature) | its source's `c:Truestamp.Verify.EntropySource.object_checks/3`, under the run's entropy pin for that source |

  **The engine** (`engine/2`) gives the rows, one for each check, in the document order of
  their parts (a stable sort, so rows sharing a part keep the order of their checks), and
  the trace: one trace row for each traced check, in the same order (section 10.6).

  **Candidates.** A check that passes with a candidate, a drand signature's, gives the
  run its candidate for the submitted-after edge (section 11.2), in the order of the rows,
  before any read's; WINDOW also names each such check's row, passing or not, as a reason
  for an absent edge (`Run`'s `derive_candidate_parts`).

  **The external gate** (section 10.2) is decided once, when DERIVE ends: it is open when
  the run has a reader and no row so far is `fail`. Otherwise it is closed, `:prior_failure`
  when a row so far fails, else `:offline`, and CHAIN and SOURCES give each of their rows
  that `skip`. Only the caller opens it; nothing in the document can.

  DERIVE reads P, K (for LINK_KEY_EVENT), the run's attribution (for the key-history row)
  and its entropy pins (for a drand signature's chain), and nothing else of the run: not
  `constructions`, which only SHAPE reads.
  """

  alias Truestamp.Verify.{Check, Config, Edge, Layout, Messages, Row, Run, Spec, TraceRow}
  alias Truestamp.Verify.JSON.Pointer
  alias Truestamp.Verify.Steps.Derive.{Links, Records}

  @doc "Step 9, DERIVE: every recomputation and every link, with the run's trace."
  @spec derive(Run.t()) :: Run.t()
  def derive(%Run{proof: proof, public_key: public_key, attribution: attribution} = run) do
    ordered =
      proof
      |> checks(public_key, attribution, run.config.networks.entropy)
      |> Pointer.sort_by(& &1.part)

    {rows, trace} = engine(ordered, run.config.messages)
    candidates = for %Check{candidate: {side, %Edge{} = edge}} <- ordered, do: {side, edge}

    parts =
      for %Check{candidate: {_side, _edge}} = check <- ordered, do: Pointer.encode(check.part)

    run = %{
      Run.add_rows(run, rows)
      | trace: trace,
        candidates: run.candidates ++ candidates,
        derive_candidate_parts: parts
    }

    %{run | external_gate: gate(run)}
  end

  defp gate(run) do
    cond do
      Run.failed?(run) -> :prior_failure
      Config.online?(run.config) -> :open
      true -> :offline
    end
  end

  @doc """
  Every check of DERIVE for P, in the order of step 9's parts (a) to (f) and of each table's
  rows, before the engine orders them. `public_key` is the 32 octets of K, `attribution` the
  run's (section 10.5), and `entropy_pins` the run's entropy pin for each source (section
  9), which names the chain of each object a source checks at DERIVE.
  """
  @spec checks(map(), <<_::256>>, String.t(), Spec.pins()) :: [Check.t()]
  def checks(proof, public_key, attribution, entropy_pins) do
    evidence =
      for {at, chain, entry} <- Layout.commitment_entries(proof),
          check <- chain.evidence_checks(at, entry),
          do: check

    objects =
      for {at, source, object} <- Layout.entropy_objects(proof),
          source.confirmed_at() == :derive,
          check <- source.object_checks(at, object, Map.fetch!(entropy_pins, source.name())),
          do: check

    Records.checks(proof) ++
      evidence ++ Links.checks(proof, public_key, attribution) ++ objects
  end

  @doc """
  The one engine: the rows and the trace of `checks`, each in DERIVE's order, the rows'
  messages written by `messages`.
  """
  @spec engine([Check.t()], module()) :: {[Row.t()], [TraceRow.t()]}
  def engine(checks, messages \\ Messages.English) do
    ordered = Pointer.sort_by(checks, & &1.part)
    rows = Enum.map(ordered, &Check.row(&1, messages))
    trace = for %Check{traced: true} = check <- ordered, do: Check.trace_row(check)
    {rows, trace}
  end
end
