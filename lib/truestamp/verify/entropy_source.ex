# Copyright (c) 2026 Truestamp, Inc.
# SPDX-License-Identifier: Apache-2.0

defmodule Truestamp.Verify.EntropySource do
  @moduledoc """
  What the engine needs of a public entropy source (SPEC.md sections 3.5, 10.2, 10.4 and
  11.2): everything about one source lives in one module, and the engine's steps hold no
  branch of their own for any source.

  The sources are the values an entropy object's `source` takes in the schema, today
  `bitcoin`, `drand`, `nist` and `stellar` (`Truestamp.Verify.Chains`). As with the chains,
  the registry is closed: a new source is a change to the specification first.

  **Where an object is confirmed** (`c:confirmed_at/0`). Most sources' objects are confirmed
  by a read, at SOURCES (section 10.4): such a source implements `c:entropy/2`, and SOURCES
  gives each of its objects a row. A source whose objects carry their own evidence, which
  DERIVE checks offline against a pin (drand's signature, under the signature method of
  section 6.5), implements `c:object_checks/3` instead: DERIVE makes those checks (section
  10.2, step 9 (f)), and SOURCES makes no read and gives the object no row.
  """

  alias Truestamp.Verify.{Check, Instant}
  alias Truestamp.Verify.JSON.Pointer
  alias Truestamp.Verify.Online.Rule

  @doc """
  Whether the source's entropy objects carry a `network`, which POLICY compares with the
  entropy pin (section 10.2, step 8). NIST has no network.
  """
  @callback networked?() :: boolean()

  @doc """
  The TIME and NISTTIME values an entropy object carries, as pointers relative to the
  object, with their class, for SHAPE's check 5 (section 10.2, step 7).
  """
  @callback entropy_times() :: [{Pointer.t(), Instant.class()}]

  @doc """
  The step that confirms the source's entropy objects: `:sources`, by the reads of section
  10.4, or `:derive`, by the checks of the evidence each object carries (section 10.2, step
  9 (f)).
  """
  @callback confirmed_at() :: :sources | :derive

  @doc """
  The SOURCES rule of section 10.4 for an entropy object, against one source. Every source
  confirmed at SOURCES implements it.
  """
  @callback entropy(Rule.context(), object :: map()) :: Rule.outcome()

  @doc """
  The checks of DERIVE for the entropy object at `at` (section 10.2, step 9 (f)), under
  `network`, the run's entropy pin for the source. Every source confirmed at DERIVE
  implements it. A check that passes may give a candidate for the submitted-after edge
  (`Truestamp.Verify.Check`'s `candidate`).
  """
  @callback object_checks(at :: Pointer.t(), object :: map(), network :: String.t() | nil) ::
              [Check.t()]

  @optional_callbacks entropy: 2, object_checks: 3
end
