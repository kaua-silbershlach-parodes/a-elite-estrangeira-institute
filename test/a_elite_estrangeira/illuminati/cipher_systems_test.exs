defmodule AEliteEstrangeira.Illuminati.CipherSystemsTest do
  use ExUnit.Case, async: true

  alias AEliteEstrangeira.Illuminati.CipherSystems

  defp goals(overrides \\ %{}) do
    Map.merge(
      %{
        kind: :cipher_goals,
        system_type: :asymmetric,
        goal: :non_repudiation,
        authenticated: true,
        integrity_verified: true,
        signed_record: true,
        signer_known: true,
        digest_present: true,
        timestamp_present: true
      },
      overrides
    )
  end

  defp symmetric(overrides \\ %{}) do
    Map.merge(
      %{
        kind: :symmetric_system,
        session_key: true,
        key_distribution_secure: true,
        distribution: :asymmetric_wrap,
        holders: 2
      },
      overrides
    )
  end

  defp hybrid(overrides \\ %{}) do
    Map.merge(
      %{
        kind: :hybrid_system,
        asymmetric_establishes_key: true,
        symmetric_carries_bulk: true,
        signing_present: true,
        bulk_with_asymmetric: false
      },
      overrides
    )
  end

  defp asymmetric(overrides \\ %{}) do
    Map.merge(
      %{
        kind: :asymmetric_system,
        private_key_shared: false,
        private_key_derivable: false,
        private_key_custody: true,
        certificate_trusted: true,
        bulk_with_asymmetric: false
      },
      overrides
    )
  end

  defp hash(overrides \\ %{}) do
    Map.merge(
      %{
        kind: :hash_function,
        algorithm: :sha256,
        digest_bits: 256,
        goal: :integrity,
        avalanche: true,
        collision_resistant: true,
        uniform_distribution: true,
        keyed_hash: false,
        shared_secret: false
      },
      overrides
    )
  end

  defp mode(overrides \\ %{}) do
    Map.merge(
      %{
        kind: :block_mode,
        mode: :cbc,
        structured_data: true,
        sensitive_data: true,
        iv_present: true,
        iv_unpredictable: true,
        iv_unique: true,
        counter_unique: true,
        counter_monotonic: true
      },
      overrides
    )
  end

  defp legacy(overrides \\ %{}) do
    Map.merge(
      %{
        kind: :legacy_cipher,
        algorithm: :triple_des,
        keying_option: 3,
        keys_distinct: true,
        sensitive_data: true,
        new_use: false,
        migration_planned: true
      },
      overrides
    )
  end

  defp modern(overrides \\ %{}) do
    Map.merge(
      %{
        kind: :modern_cipher,
        algorithm: :aes,
        key_bits: 256,
        block_bits: 128,
        rounds: 14,
        publicly_defined: true,
        free_use: true,
        efficient: true,
        confusion: true,
        diffusion: true,
        round_key_added: true
      },
      overrides
    )
  end

  defp evaluate(records) do
    {:ok, result} = CipherSystems.evaluate(%{records: records})
    result
  end

  test "complete set is allowed with summary" do
    result =
      evaluate([goals(), symmetric(), hybrid(), asymmetric(), hash(), mode(), legacy(), modern()])

    assert result.summary.total == 8
    assert result.summary.allowed == 8
    assert result.summary.denied == 0
    assert result.summary.preferred == 2
  end

  test "non repudiation needs authentication and integrity together" do
    result = evaluate([goals(%{authenticated: false}), goals(%{integrity_verified: false})])
    assert Enum.all?(result.records, &(&1.decision == :deny))
  end

  test "hash claimed for confidentiality is denied" do
    result = evaluate([goals(%{system_type: :hash, goal: :confidentiality})])
    assert hd(result.records).decision == :deny
    assert :hash_claimed_for_confidentiality in hd(result.records).reasons
  end

  test "shared key cannot claim non repudiation" do
    result = evaluate([goals(%{system_type: :symmetric})])
    assert :shared_key_non_repudiation in hd(result.records).reasons
  end

  test "unsigned record is held" do
    result = evaluate([goals(%{signed_record: false})])
    assert hd(result.records).decision == :hold
  end

  test "insecure key distribution is denied" do
    result = evaluate([symmetric(%{key_distribution_secure: false})])
    assert hd(result.records).decision == :deny
  end

  test "exposure grows with holders" do
    result = evaluate([symmetric(%{holders: 50})])
    assert :shared_secret_exposure_grows in hd(result.records).reasons
  end

  test "hybrid needs establishment bulk cipher and signing" do
    result = evaluate([hybrid(%{signing_present: false})])
    assert hd(result.records).decision == :hold
    assert :signing_absent in hd(result.records).reasons
  end

  test "bulk data on asymmetric mechanism is held" do
    result = evaluate([hybrid(%{bulk_with_asymmetric: true})])
    assert :bulk_data_on_asymmetric in hd(result.records).reasons
  end

  test "shared or derivable private key is denied" do
    result =
      evaluate([
        asymmetric(%{private_key_shared: true}),
        asymmetric(%{private_key_derivable: true})
      ])

    assert Enum.all?(result.records, &(&1.decision == :deny))
  end

  test "untrusted certificate is denied" do
    result = evaluate([asymmetric(%{certificate_trusted: false})])
    assert hd(result.records).decision == :deny
  end

  test "legacy digests are rejected" do
    result =
      evaluate([
        hash(%{algorithm: :md5, digest_bits: 128}),
        hash(%{algorithm: :sha1, digest_bits: 160})
      ])

    assert Enum.all?(result.records, &(&1.decision == :deny))
    assert Enum.all?(result.records, &(&1.status == :rejected))
  end

  test "keyed hash authenticates with shared secret" do
    result = evaluate([hash(%{goal: :authentication, keyed_hash: true, shared_secret: true})])
    assert hd(result.records).decision == :allow
  end

  test "unkeyed hash cannot authenticate" do
    result = evaluate([hash(%{goal: :authentication})])
    assert :unkeyed_hash_for_authentication in hd(result.records).reasons
  end

  test "codebook leaks patterns on structured sensitive data" do
    result = evaluate([mode(%{mode: :ecb})])
    assert hd(result.records).decision == :deny
    assert :codebook_pattern_leakage in hd(result.records).reasons
  end

  test "chaining mode requires present unpredictable unique vector" do
    result = evaluate([mode(%{iv_present: false}), mode(%{iv_unique: false})])
    assert Enum.all?(result.records, &(&1.decision == :deny))
  end

  test "counter reuse is denied" do
    result = evaluate([mode(%{mode: :ctr, counter_unique: false})])
    assert :counter_reused in hd(result.records).reasons
  end

  test "mode properties describe stream and propagation" do
    assert CipherSystems.mode_properties(:ecb).iv_required == false
    assert CipherSystems.mode_properties(:cbc).error_propagation == true
    assert CipherSystems.mode_properties(:ofb).stream == true
    assert CipherSystems.mode_properties(:ctr).parallel == true
    assert CipherSystems.mode_properties(:unknown) == nil
  end

  test "legacy single cipher on sensitive data is denied" do
    result = evaluate([legacy(%{algorithm: :des})])
    assert hd(result.records).decision == :deny
    assert hd(result.records).effective_strength == 56
  end

  test "double encryption falls to meet in the middle" do
    result = evaluate([legacy(%{algorithm: :double_des})])
    assert :meet_in_the_middle_weakness in hd(result.records).reasons
    assert CipherSystems.effective_strength(:double_des, 112, 2) == 57
  end

  test "triple keying options set effective strength" do
    assert CipherSystems.effective_strength(:triple_des, 56, 1) == 56
    assert CipherSystems.effective_strength(:triple_des, 112, 2) == 80
    assert CipherSystems.effective_strength(:triple_des, 168, 3) == 112
  end

  test "single key triple gains nothing" do
    result = evaluate([legacy(%{keying_option: 1})])
    assert :single_key_no_gain in hd(result.records).reasons
  end

  test "modern parameters by key size are allowed" do
    result =
      evaluate([
        modern(%{key_bits: 128, rounds: 10}),
        modern(%{key_bits: 192, rounds: 12}),
        modern()
      ])

    assert Enum.all?(result.records, &(&1.decision == :allow))
    assert Enum.all?(result.records, &(&1.status == :preferred))
  end

  test "unsupported modern parameters are denied" do
    result =
      evaluate([
        modern(%{block_bits: 64}),
        modern(%{key_bits: 64, rounds: 10}),
        modern(%{rounds: 10})
      ])

    assert Enum.all?(result.records, &(&1.decision == :deny))
  end

  test "invalid requests are rejected" do
    assert CipherSystems.evaluate(%{}) == {:error, :invalid_request}
    assert CipherSystems.evaluate(%{records: []}) == {:error, :invalid_request}
    assert CipherSystems.evaluate(%{records: [%{kind: :unknown}]}) == {:error, :invalid_request}
    assert CipherSystems.evaluate("x") == {:error, :invalid_request}
  end
end
