defmodule AEliteEstrangeira.Illuminati.PublicKeyCryptographyTest do
  use ExUnit.Case, async: true

  alias AEliteEstrangeira.Illuminati.PublicKeyCryptography

  defp symmetric(overrides \\ %{}) do
    Map.merge(
      %{
        kind: :symmetric_algorithm,
        algorithm: :twofish,
        block_bits: 128,
        key_bits: 256,
        sensitive_data: true,
        new_use: true,
        migration_planned: true
      },
      overrides
    )
  end

  defp problem(overrides \\ %{}) do
    Map.merge(
      %{
        kind: :intractable_problem,
        problem: :factoring,
        algorithm: :rsa,
        key_bits: 3072,
        trapdoor_present: true,
        polynomial_time_solvable: false,
        private_key_derivable: false
      },
      overrides
    )
  end

  defp agreement(overrides \\ %{}) do
    Map.merge(
      %{
        kind: :key_agreement,
        algorithm: :diffie_hellman,
        key_bits: 3072,
        prior_exchange: false,
        derived_key_used: true,
        exchange_authenticated: true,
        ephemeral_values: true,
        confidentiality_claimed: false
      },
      overrides
    )
  end

  defp signature(overrides \\ %{}) do
    Map.merge(
      %{
        kind: :digital_signature,
        algorithm: :rsa,
        digest_bits: 256,
        digest_created: true,
        signed_with_private_key: true,
        signature_attached: true,
        digest_recomputed: true,
        verified_with_public_key: true,
        digests_match: true,
        confidentiality_claimed: false,
        separate_encryption: false
      },
      overrides
    )
  end

  defp code_signing(overrides \\ %{}) do
    Map.merge(
      %{
        kind: :code_signing,
        digest_created: true,
        signed_with_private_key: true,
        digests_match: true,
        certificate_present: true,
        authority_trusted: true,
        warns_before_execution: true
      },
      overrides
    )
  end

  defp keyed_hash(overrides \\ %{}) do
    Map.merge(
      %{
        kind: :keyed_hash,
        digest_bits: 256,
        pre_shared_key: true,
        key_protected: true,
        key_rotated: true,
        individual_signer_claimed: false,
        confidentiality_claimed: false
      },
      overrides
    )
  end

  defp hybrid(overrides \\ %{}) do
    Map.merge(
      %{
        kind: :hybrid_session,
        asymmetric_protects_session_key: true,
        symmetric_carries_bulk: true,
        hash_verifies_integrity: true,
        bulk_with_asymmetric: false,
        prior_exchange: false
      },
      overrides
    )
  end

  defp strength(overrides \\ %{}) do
    Map.merge(
      %{kind: :strength_equivalence, algorithm: :rsa, strength_bits: 128, key_bits: 3072},
      overrides
    )
  end

  defp infrastructure(overrides \\ %{}) do
    Map.merge(
      %{
        kind: :public_key_infrastructure,
        certification_authority: true,
        registration_authority: true,
        certificate_holders: true,
        validating_clients: true,
        repository: true,
        identity_bound: true,
        authority_trusted: true,
        revocation_checked: true
      },
      overrides
    )
  end

  defp evaluate(record) do
    {:ok, result} = PublicKeyCryptography.evaluate(%{records: [record]})
    hd(result.records)
  end

  test "valid records of every kind are allowed" do
    records = [
      symmetric(),
      problem(),
      agreement(),
      signature(),
      code_signing(),
      keyed_hash(),
      hybrid(),
      strength(),
      infrastructure()
    ]

    assert {:ok, result} = PublicKeyCryptography.evaluate(%{records: records})
    assert result.summary.total == 9
    assert result.summary.allowed == 9
    assert result.summary.denied == 0
  end

  test "algorithm shapes are exact" do
    assert PublicKeyCryptography.algorithm_shape(:blowfish).blocks == [64]
    assert PublicKeyCryptography.algorithm_shape(:twofish).keys == [128, 192, 256]
    assert PublicKeyCryptography.algorithm_shape(:rc5).keys == {0, 2040}
    assert PublicKeyCryptography.algorithm_shape(:rc6).blocks == [128]
    assert evaluate(symmetric(%{algorithm: :rc6, key_bits: 192})).decision == :allow
    assert evaluate(symmetric(%{algorithm: :twofish, key_bits: 160})).decision == :deny
    assert evaluate(symmetric(%{block_bits: 64})).decision == :deny
  end

  test "legacy block and small keys are held or denied" do
    legacy = symmetric(%{algorithm: :blowfish, block_bits: 64, key_bits: 256})
    assert evaluate(legacy).decision == :hold
    assert :legacy_block_new_use in evaluate(legacy).reasons
    small = symmetric(%{algorithm: :rc5, block_bits: 128, key_bits: 64})
    assert evaluate(small).decision == :deny
    assert :key_below_minimum in evaluate(small).reasons
  end

  test "intractable problem requires trapdoor and hardness" do
    assert evaluate(problem(%{trapdoor_present: false})).decision == :deny
    assert evaluate(problem(%{polynomial_time_solvable: true})).decision == :deny
    assert evaluate(problem(%{private_key_derivable: true})).decision == :deny

    curve =
      problem(%{
        problem: :elliptic_curve,
        algorithm: :ecc,
        key_bits: 256,
        constrained_device: true
      })

    assert evaluate(curve).decision == :allow
  end

  test "key agreement is not encryption" do
    assert evaluate(agreement(%{confidentiality_claimed: true})).decision == :deny
    assert evaluate(agreement(%{exchange_authenticated: false})).decision == :deny
    assert evaluate(agreement(%{derived_key_used: false})).decision == :hold
    assert evaluate(agreement(%{ephemeral_values: false})).decision == :hold
  end

  test "signature proves origin and integrity, never confidentiality" do
    assert evaluate(signature()).status == :preferred
    assert evaluate(signature(%{digests_match: false})).decision == :deny
    assert evaluate(signature(%{signed_with_private_key: false})).decision == :deny
    assert evaluate(signature(%{confidentiality_claimed: true})).decision == :deny

    encrypted = signature(%{confidentiality_claimed: true, separate_encryption: true})
    assert evaluate(encrypted).decision == :allow
    assert evaluate(signature(%{digest_bits: 160})).decision == :deny
  end

  test "code signing warns before execution" do
    assert evaluate(code_signing()).decision == :allow
    assert evaluate(code_signing(%{warns_before_execution: false})).decision == :deny
    assert evaluate(code_signing(%{authority_trusted: false})).decision == :deny
    assert evaluate(code_signing(%{certificate_present: false})).decision == :deny
  end

  test "keyed hash authenticates a holder, not an individual" do
    assert evaluate(keyed_hash()).decision == :allow
    assert evaluate(keyed_hash(%{individual_signer_claimed: true})).decision == :deny
    assert evaluate(keyed_hash(%{pre_shared_key: false})).decision == :deny
    assert evaluate(keyed_hash(%{key_rotated: false})).decision == :hold
  end

  test "hybrid session combines both families" do
    assert evaluate(hybrid()).decision == :allow
    assert evaluate(hybrid(%{bulk_with_asymmetric: true})).decision == :hold
    assert evaluate(hybrid(%{symmetric_carries_bulk: false})).decision == :deny
    assert evaluate(hybrid(%{hash_verifies_integrity: false})).decision == :hold
  end

  test "strength equivalence is not equal length" do
    assert PublicKeyCryptography.required_key_bits(112, :rsa) == 2048
    assert PublicKeyCryptography.required_key_bits(128, :ecc) == {256, 383}
    assert PublicKeyCryptography.required_key_bits(256, :rsa) == 15360
    assert evaluate(strength(%{key_bits: 2048})).decision == :deny
    assert evaluate(strength(%{algorithm: :ecc, key_bits: 256})).decision == :allow
    assert evaluate(strength(%{algorithm: :ecc, key_bits: 224})).decision == :deny
  end

  test "infrastructure needs all five components" do
    assert evaluate(infrastructure()).decision == :allow
    assert evaluate(infrastructure(%{certification_authority: false})).decision == :deny
    assert evaluate(infrastructure(%{identity_bound: false})).decision == :deny
    assert evaluate(infrastructure(%{revocation_checked: false})).decision == :deny
    assert evaluate(infrastructure(%{repository: false})).decision == :hold
    assert evaluate(infrastructure(%{registration_authority: false})).decision == :hold
  end

  test "invalid requests are rejected" do
    assert PublicKeyCryptography.evaluate(%{}) == {:error, :invalid_request}
    assert PublicKeyCryptography.evaluate(%{records: []}) == {:error, :invalid_request}

    assert PublicKeyCryptography.evaluate(%{records: [%{kind: :unknown}]}) ==
             {:error, :invalid_request}

    assert PublicKeyCryptography.evaluate(nil) == {:error, :invalid_request}
  end
end
