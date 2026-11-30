# Copyright (c) 2026 Truestamp, Inc.
# SPDX-License-Identifier: Apache-2.0

defmodule Truestamp.Verify.Steps.Configuration do
  @moduledoc """
  Step 0 of SPEC.md section 10.2, CONFIGURATION, before the file is read: it fixes E_v, the
  network pins, the sources of an online run, and the keyring that governs key binding,
  which the verifier's role decides (section 8).

  | Role and trust | Keyring that governs | `trust_root.kind` |
  |---|---|---|
  | internal, a verified key chain | its keys; under `prod`, a non-production key, and outside `test`, VECTOR_KEY, is `configuration_error` (section 6.4) | `key_chain` |
  | internal, `:unavailable` | none: key binding fails `keyring_unavailable` | `key_chain` |
  | external, `:keyless` | none: keyless mode | `none` |
  | external, `:default`, `prod`, offline | the compiled pin | `compiled_pin` |
  | external, `:default`, `prod`, online | the keyring read in this run from `https://www.truestamp.com/.well-known/keyring.json`; a failed read binds no key, and a source that read another location is `configuration_error` | `current_keyring` |
  | external, `:default`, another E_v | `configuration_error` (section 6.4) | |
  | external, a supplied keyring's bytes or file | that keyring | `supplied_keyring` |
  | external, `{:keyring_source, ...}` | the keyring read in this run; a failed read binds no key | `supplied_keyring` |

  Every keyring is loaded through the load checks of step 0 (`Truestamp.Verify.Keyring`). A
  keyring file or a configured keyring that fails one is `configuration_error`; a keyring
  read online that fails, for any reason, is a failed read, never a bare rejection (section
  8.3). A keyring read online is the one read in this run, so an answer its source marks
  cached is a failed read too. A keyring file that cannot be read at all is an input that
  cannot be read (`Truestamp.Verify.ReadError`, exit code 1).

  The drand pins of `spec/drand-chains.json` are loaded through the load checks of section
  6.5 when the library compiles (`Truestamp.Verify.Spec.DrandChains`), so a pin that fails
  one stops the build, and no run starts with it. This library checks drand rounds by the
  signature method of section 6.5, so a run needs no drand source, online or not.

  In an online run, every Stellar and Bitcoin network the run pins must have a source, and
  each source's identity is confirmed, before the file is read; a source on the wrong
  network, a policy `{:at_least, n}` whose n is 0 or above the number of its network's
  sources, and more than one NIST source are each `configuration_error` (section 9).

  Each `configuration_error` names the check that failed, and the chain and network it
  concerns (`Truestamp.Verify.Rejection`, its `reason`, `chain` and `network`), and keeps its
  message's id and assigns.

  When the step passes it reports one row, `pass`, with part null.
  """

  alias Truestamp.Verify.{Config, JSON, Keyring, ReadError, Rejection, Row, Run, TrustRoot}
  alias Truestamp.Verify.Messages
  alias Truestamp.Verify.Online.Frame

  @truestamp_url Keyring.truestamp_url()

  # The message of each reason a configuration_error gives (`Truestamp.Verify.Rejection`).
  @messages %{
    no_keyring: :configuration_no_keyring,
    keyring_refused: :configuration_keyring_refused,
    current_keyring_location: :configuration_current_keyring_location,
    no_source: :configuration_no_source,
    identity_forbidden: :configuration_identity_forbidden,
    invalid_policy: :configuration_invalid_policy,
    nist_sources: :configuration_nist_sources
  }

  @doc "Step 0: `{:ok, run}`, a bare rejection, or an input that cannot be read."
  @spec configuration(Config.t()) ::
          {:ok, Run.t()} | {:rejected, Rejection.t()} | {:error, ReadError.t()}
  def configuration(%Config{} = config) do
    deadline = deadline(config)

    with {:ok, keyring, trust_root} <- governing_keyring(config),
         {:ok, frame} <- frame(config, deadline) do
      run = %Run{
        config: config,
        keyring: keyring,
        trust_root: trust_root,
        frame: frame,
        deadline: deadline
      }

      values = %{
        "environment" => config.environment,
        "online" => Config.online?(config),
        "trust_root" => Atom.to_string(trust_root.kind)
      }

      message =
        Run.message(run, :configuration_pass, %{
          environment: config.environment,
          kind: trust_root.kind
        })

      {:ok, Run.add_row(run, Row.pass(:configuration, nil, message, values))}
    end
  end

  defp deadline(%Config{deadline: nil}), do: nil
  defp deadline(%Config{deadline: ms}), do: System.monotonic_time(:millisecond) + ms

  # ---------------------------------------------------------------------------------------
  # The keyring that governs

  defp governing_keyring(%Config{trust: {:key_chain, :unavailable}}),
    do: {:ok, :unavailable, %TrustRoot{kind: :key_chain}}

  defp governing_keyring(%Config{trust: {:key_chain, keys}} = config) do
    case Keyring.from_key_chain(keys, config.environment) do
      {:ok, keyring} -> {:ok, keyring, %TrustRoot{kind: :key_chain}}
      {:error, failure} -> refused(config, failure)
    end
  end

  defp governing_keyring(%Config{trust: :keyless}), do: {:ok, nil, %TrustRoot{kind: :none}}

  defp governing_keyring(%Config{trust: :default, environment: "prod"} = config) do
    if Config.online?(config),
      do: read_online(config.current_keyring, config, :current_keyring),
      else: load(Keyring.compiled_pin(), config, nil, :compiled_pin)
  end

  defp governing_keyring(%Config{trust: :default} = config),
    do: rejected(config, :no_keyring, %{environment: config.environment})

  defp governing_keyring(%Config{trust: {:keyring, bytes, location}} = config),
    do: load(bytes, config, location, :supplied_keyring)

  defp governing_keyring(%Config{trust: {:keyring_file, path}} = config) do
    case JSON.read_file(path) do
      {:ok, bytes} -> load(bytes, config, path, :supplied_keyring)
      {:error, :input_too_large} -> refused(config, {:json, :input_too_large})
      {:error, {:unreadable, reason}} -> {:error, ReadError.new(path, reason)}
    end
  end

  defp governing_keyring(%Config{trust: {:keyring_source, source}} = config),
    do: read_online(source, config, :supplied_keyring)

  defp load(bytes, config, location, kind) do
    case Keyring.load(bytes, config.environment, location) do
      {:ok, keyring} ->
        {:ok, keyring, %TrustRoot{kind: kind, digest: keyring.digest, location: location}}

      {:error, failure} ->
        refused(config, failure)
    end
  end

  # A keyring read online: any failure is a failed read, so no key binds (section 8.3). The
  # keyring is the one "read in this run" (sections 8.3 and 10.5), so an answer from a cache
  # is a failed read too. Only the keyring read from Truestamp's own URL is a current
  # keyring; a source that read another is a configuration the caller wrote wrong, since a
  # keyring from another origin is a supplied keyring (section 8.3).
  defp read_online({module, state}, config, kind) do
    case fetch(module, state) do
      {:ok, keyring, location, meta} when is_binary(location) ->
        fetched(keyring, location, meta, config, kind)

      _failed ->
        {:ok, :unavailable, %TrustRoot{kind: kind}}
    end
  end

  defp fetched(_keyring, location, _meta, config, :current_keyring)
       when location != @truestamp_url,
       do: rejected(config, :current_keyring_location, %{location: location})

  defp fetched(keyring, location, %{cached: false}, config, kind) do
    case load_read(keyring, config.environment, location) do
      {:ok, keyring} ->
        {:ok, keyring, %TrustRoot{kind: kind, digest: keyring.digest, location: location}}

      {:error, _failure} ->
        {:ok, :unavailable, %TrustRoot{kind: kind, location: location}}
    end
  end

  defp fetched(_keyring, location, _cached_or_malformed, _config, kind),
    do: {:ok, :unavailable, %TrustRoot{kind: kind, location: location}}

  defp fetch(module, state) do
    module.fetch(state)
  catch
    _kind, _reason -> {:error, :keyring_source_fault}
  end

  defp load_read({:bytes, bytes}, environment, location) when is_binary(bytes),
    do: Keyring.load(bytes, environment, location)

  defp load_read({:value, value}, environment, location),
    do: Keyring.load_value(value, environment, location)

  defp load_read(_keyring, _environment, _location), do: {:error, :keyring_members}

  defp refused(config, failure), do: rejected(config, :keyring_refused, %{failure: failure})

  # A configuration_error, with the check of step 0 that failed (`reason`), the chain and
  # network it concerns, and its message, kept with its assigns.
  defp rejected(%Config{messages: messages}, reason, assigns) do
    message = Messages.rendered(messages, Map.fetch!(@messages, reason), assigns)
    {chain, network} = concerns(reason, assigns)

    {:rejected,
     Rejection.new(:configuration_error, message, nil,
       reason: reason,
       chain: chain,
       network: network
     )}
  end

  defp concerns(:nist_sources, _assigns), do: {"nist", nil}
  defp concerns(_reason, %{chain: chain, network: network}), do: {chain, network}
  defp concerns(_reason, _assigns), do: {nil, nil}

  # ---------------------------------------------------------------------------------------
  # The sources of an online run

  defp frame(config, deadline) do
    case Frame.build(config, deadline) do
      {:ok, frame} ->
        {:ok, frame}

      {:configuration_error, reason, assigns}
      when reason in [:no_source, :identity_forbidden, :invalid_policy, :nist_sources] ->
        rejected(config, reason, assigns)
    end
  end
end
