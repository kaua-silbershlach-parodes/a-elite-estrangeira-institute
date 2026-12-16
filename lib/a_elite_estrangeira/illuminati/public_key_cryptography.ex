defmodule AEliteEstrangeira.Illuminati.PublicKeyCryptography do
  @moduledoc """
  Deterministic public key cryptography and trust decision.

  Variable length symmetric block ciphers remain part of the
  inventory. One legacy design fixes a 64 bit block with a
  variable key from 32 to 448 bits, its successor fixes a
  128 bit block with 128, 192 or 256 bit keys, another
  family allows 32, 64 or 128 bit blocks with keys up to
  2040 bits, and its successor fixes a 128 bit block with
  128, 192 or 256 bit keys. Parameters outside the defined
  shape are rejected, a 64 bit block is held as legacy for
  new sensitive use, and a key below 128 bits never carries
  sensitive data.

  Public key systems rest on intractable problems: one way
  functions with a trapdoor that are easy forward, hard to
  reverse in polynomial time, and easy again for the holder
  of the private key. Factoring a large integer into its
  two prime factors, the discrete logarithm over finite
  fields, and the discrete logarithm over elliptic curves
  are the three recognised bases. Elliptic curve systems
  reach high security at shorter key lengths with lower
  power and storage, which suits constrained devices. A
  problem solvable in polynomial time, a missing trapdoor,
  or a private key derivable from the public key breaks
  the construction.

  Key agreement lets two parties derive a shared symmetric
  key over a public channel with no prior exchange, using
  discrete logarithms. Agreement itself encrypts nothing
  and provides no confidentiality: the derived key must
  then drive a symmetric cipher, the exchange must be
  authenticated so no intermediary can sit between the
  parties, and ephemeral values keep past sessions safe
  when a long term key later falls.

  A digital signature hashes the content, signs the digest
  with the private key, and attaches the signature to the
  original. Verification recomputes the digest locally,
  recovers the signed digest with the public key, and
  compares them. A match proves authentication and
  integrity together, which is non repudiation; a mismatch
  proves nothing and fails closed. A signature never
  provides confidentiality, so sensitive content still
  needs separate encryption. Code signing applies the
  same proof to an executable under a code signing
  certificate from a trusted authority, and an invalid
  signature warns before execution, never after.

  A keyed hash over a pre shared key authenticates a
  holder of that key and verifies integrity where a full
  public key infrastructure is unnecessary, such as
  authenticated transfers between known nodes. Because
  every holder shares one secret it cannot name an
  individual signer and gives no non repudiation, the key
  must be protected and rotated on both sides, and a
  legacy digest weakens the result.

  Real sessions combine both families. The asymmetric
  mechanism, slower by orders of magnitude and weaker per
  key bit, protects only a random value or session key
  with no pre sharing; the symmetric cipher then carries
  bulk data at speed, and hashes verify session integrity.
  Equivalent strength is not equal length: 112 bits of
  symmetric strength needs about 2048 bit factoring based
  keys or 224 to 255 bit elliptic curve keys, 128 needs
  3072 or 256 to 383, 192 needs 7680 or 384 to 511, and
  256 needs 15360 or 512 and above. A key below the
  equivalence for its claimed strength is rejected.

  A public key infrastructure manages creating,
  maintaining and revoking certificates through five
  components: certification authorities that issue and
  revoke, registration authorities that vouch for the
  binding between a public key, an identity and its
  attributes, certificate holders who sign, clients who
  validate signatures and certification paths from a
  trusted authority key, and repositories that publish
  certificates and revocation lists. A missing component,
  an untrusted authority, an unbound identity, or a
  revocation state that cannot be checked breaks trust.
  """

  @kinds [
    :symmetric_algorithm,
    :intractable_problem,
    :key_agreement,
    :digital_signature,
    :code_signing,
    :keyed_hash,
    :hybrid_session,
    :strength_equivalence,
    :public_key_infrastructure
  ]
  @algorithms [:blowfish, :twofish, :rc5, :rc6, :rsa, :diffie_hellman, :el_gamal, :dsa, :ecc]
  @problems [:factoring, :discrete_logarithm, :elliptic_curve]
  @boolean_fields [
    :sensitive_data,
    :new_use,
    :migration_planned,
    :trapdoor_present,
    :polynomial_time_solvable,
    :private_key_derivable,
    :constrained_device,
    :prior_exchange,
    :derived_key_used,
    :exchange_authenticated,
    :ephemeral_values,
    :confidentiality_claimed,
    :digest_created,
    :signed_with_private_key,
    :signature_attached,
    :digest_recomputed,
    :verified_with_public_key,
    :digests_match,
    :separate_encryption,
    :certificate_present,
    :authority_trusted,
    :warns_before_execution,
    :pre_shared_key,
    :key_protected,
    :key_rotated,
    :individual_signer_claimed,
    :asymmetric_protects_session_key,
    :symmetric_carries_bulk,
    :hash_verifies_integrity,
    :bulk_with_asymmetric,
    :certification_authority,
    :registration_authority,
    :certificate_holders,
    :validating_clients,
    :repository,
    :identity_bound,
    :revocation_checked
  ]
  @max_records 64
  @shapes %{
    blowfish: %{blocks: [64], keys: {32, 448}},
    twofish: %{blocks: [128], keys: [128, 192, 256]},
    rc5: %{blocks: [32, 64, 128], keys: {0, 2040}},
    rc6: %{blocks: [128], keys: [128, 192, 256]}
  }
  @equivalence %{
    112 => %{rsa: 2048, ecc: {224, 255}},
    128 => %{rsa: 3072, ecc: {256, 383}},
    192 => %{rsa: 7680, ecc: {384, 511}},
    256 => %{rsa: 15360, ecc: {512, 8192}}
  }

  @spec evaluate(map()) :: {:ok, map()} | {:error, :invalid_request}
  def evaluate(%{} = request) do
    records = Map.get(request, :records)

    with true <- is_list(records) and records != [] and length(records) <= @max_records,
         true <- Enum.all?(records, &valid_record?/1) do
      evaluated = Enum.map(records, &evaluate_record/1)

      {:ok,
       %{
         records: evaluated,
         summary: %{
           total: length(evaluated),
           allowed: count_decision(evaluated, :allow),
           held: count_decision(evaluated, :hold),
           denied: count_decision(evaluated, :deny),
           preferred: Enum.count(evaluated, &(&1.status == :preferred)),
           legacy: Enum.count(evaluated, &(&1.status == :legacy))
         }
       }}
    else
      _ -> {:error, :invalid_request}
    end
  end

  def evaluate(_request), do: {:error, :invalid_request}

  @spec required_key_bits(integer(), atom()) :: integer() | {integer(), integer()} | nil
  def required_key_bits(strength, family) do
    case Map.get(@equivalence, strength) do
      nil -> nil
      entry -> Map.get(entry, family)
    end
  end

  @spec algorithm_shape(atom()) :: map() | nil
  def algorithm_shape(algorithm), do: Map.get(@shapes, algorithm)

  defp valid_record?(%{} = record) do
    Map.get(record, :kind) in @kinds and
      Map.get(record, :algorithm, :rsa) in @algorithms and
      Map.get(record, :problem, :factoring) in @problems and
      level?(Map.get(record, :key_bits, 0), 16384) and
      level?(Map.get(record, :block_bits, 0), 4096) and
      level?(Map.get(record, :digest_bits, 0), 4096) and
      Map.get(record, :strength_bits, 128) in [112, 128, 192, 256] and
      Enum.all?(@boolean_fields, fn field -> is_boolean(Map.get(record, field, false)) end)
  end

  defp valid_record?(_record), do: false
  defp level?(value, max), do: is_integer(value) and value >= 0 and value <= max
  defp flag(record, field), do: Map.get(record, field, false)

  defp evaluate_record(record) do
    reasons =
      []
      |> symmetric_reasons(record)
      |> problem_reasons(record)
      |> agreement_reasons(record)
      |> signature_reasons(record)
      |> code_signing_reasons(record)
      |> keyed_hash_reasons(record)
      |> hybrid_reasons(record)
      |> strength_reasons(record)
      |> infrastructure_reasons(record)

    %{
      kind: record.kind,
      algorithm: Map.get(record, :algorithm, :rsa),
      status: status(record),
      decision: decide(reasons),
      reasons: reasons,
      score: max(0, 100 - 10 * length(reasons))
    }
  end

  defp status(%{kind: kind}) when kind in [:digital_signature, :hybrid_session], do: :preferred

  defp status(%{kind: :symmetric_algorithm, algorithm: algorithm})
       when algorithm in [:blowfish, :rc5], do: :legacy

  defp status(_record), do: :standard

  defp symmetric_reasons(reasons, %{kind: :symmetric_algorithm} = record) do
    algorithm = Map.get(record, :algorithm, :twofish)
    shape = Map.get(@shapes, algorithm)
    key_bits = Map.get(record, :key_bits, 0)
    block_bits = Map.get(record, :block_bits, 0)

    reasons
    |> add_if(is_nil(shape), :algorithm_shape_unknown)
    |> add_if(not is_nil(shape) and block_bits not in shape.blocks, :block_size_unsupported)
    |> add_if(not is_nil(shape) and not key_allowed?(shape.keys, key_bits), :key_size_unsupported)
    |> add_if(
      block_bits == 64 and flag(record, :new_use) and flag(record, :sensitive_data),
      :legacy_block_new_use
    )
    |> add_if(key_bits < 128 and flag(record, :sensitive_data), :key_below_minimum)
    |> add_if(
      algorithm in [:blowfish, :rc5] and not flag(record, :migration_planned),
      :migration_unplanned
    )
  end

  defp symmetric_reasons(reasons, _record), do: reasons

  defp key_allowed?(keys, key_bits) when is_list(keys), do: key_bits in keys
  defp key_allowed?({low, high}, key_bits), do: key_bits >= low and key_bits <= high

  defp problem_reasons(reasons, %{kind: :intractable_problem} = record) do
    reasons
    |> add_unless(flag(record, :trapdoor_present), :trapdoor_absent)
    |> add_if(flag(record, :polynomial_time_solvable), :problem_tractable)
    |> add_if(flag(record, :private_key_derivable), :private_key_derivable)
    |> add_if(Map.get(record, :key_bits, 0) < 224, :key_below_minimum)
  end

  defp problem_reasons(reasons, _record), do: reasons

  defp agreement_reasons(reasons, %{kind: :key_agreement} = record) do
    reasons
    |> add_if(flag(record, :confidentiality_claimed), :agreement_claimed_as_encryption)
    |> add_unless(flag(record, :derived_key_used), :derived_key_unused)
    |> add_unless(flag(record, :exchange_authenticated), :exchange_unauthenticated)
    |> add_unless(flag(record, :ephemeral_values), :ephemeral_values_absent)
    |> add_if(
      Map.get(record, :key_bits, 0) < 2048 and
        Map.get(record, :algorithm, :diffie_hellman) != :ecc,
      :key_below_minimum
    )
  end

  defp agreement_reasons(reasons, _record), do: reasons

  defp signature_reasons(reasons, %{kind: :digital_signature} = record) do
    reasons
    |> add_unless(flag(record, :digest_created), :digest_absent)
    |> add_unless(flag(record, :signed_with_private_key), :private_key_signature_absent)
    |> add_unless(flag(record, :signature_attached), :signature_unattached)
    |> add_unless(flag(record, :digest_recomputed), :digest_not_recomputed)
    |> add_unless(flag(record, :verified_with_public_key), :public_key_verification_absent)
    |> add_unless(flag(record, :digests_match), :digests_mismatch)
    |> add_if(
      flag(record, :confidentiality_claimed) and not flag(record, :separate_encryption),
      :signature_claimed_for_confidentiality
    )
    |> add_if(Map.get(record, :digest_bits, 256) < 256, :digest_below_minimum)
  end

  defp signature_reasons(reasons, _record), do: reasons

  defp code_signing_reasons(reasons, %{kind: :code_signing} = record) do
    reasons
    |> add_unless(flag(record, :digest_created), :digest_absent)
    |> add_unless(flag(record, :signed_with_private_key), :private_key_signature_absent)
    |> add_unless(flag(record, :digests_match), :digests_mismatch)
    |> add_unless(flag(record, :certificate_present), :certificate_absent)
    |> add_unless(flag(record, :authority_trusted), :authority_untrusted)
    |> add_unless(flag(record, :warns_before_execution), :warning_after_execution)
  end

  defp code_signing_reasons(reasons, _record), do: reasons

  defp keyed_hash_reasons(reasons, %{kind: :keyed_hash} = record) do
    reasons
    |> add_unless(flag(record, :pre_shared_key), :pre_shared_key_absent)
    |> add_unless(flag(record, :key_protected), :shared_key_unprotected)
    |> add_unless(flag(record, :key_rotated), :shared_key_unrotated)
    |> add_if(flag(record, :individual_signer_claimed), :shared_key_names_individual)
    |> add_if(flag(record, :confidentiality_claimed), :keyed_hash_claimed_for_confidentiality)
    |> add_if(Map.get(record, :digest_bits, 256) < 256, :digest_below_minimum)
  end

  defp keyed_hash_reasons(reasons, _record), do: reasons

  defp hybrid_reasons(reasons, %{kind: :hybrid_session} = record) do
    reasons
    |> add_unless(flag(record, :asymmetric_protects_session_key), :session_key_unprotected)
    |> add_unless(flag(record, :symmetric_carries_bulk), :bulk_cipher_absent)
    |> add_unless(flag(record, :hash_verifies_integrity), :session_integrity_unverified)
    |> add_if(flag(record, :bulk_with_asymmetric), :bulk_data_on_asymmetric)
    |> add_if(flag(record, :prior_exchange), :pre_sharing_unnecessary)
  end

  defp hybrid_reasons(reasons, _record), do: reasons

  defp strength_reasons(reasons, %{kind: :strength_equivalence} = record) do
    strength = Map.get(record, :strength_bits, 128)
    algorithm = Map.get(record, :algorithm, :rsa)
    key_bits = Map.get(record, :key_bits, 0)
    family = if algorithm == :ecc, do: :ecc, else: :rsa
    required = required_key_bits(strength, family)

    reasons
    |> add_if(is_integer(required) and key_bits < required, :key_below_equivalence)
    |> add_if(is_tuple(required) and key_bits < elem(required, 0), :key_below_equivalence)
    |> add_if(
      algorithm == :ecc and not flag(record, :constrained_device) and key_bits > 512,
      :oversized_curve_key
    )
  end

  defp strength_reasons(reasons, _record), do: reasons

  defp infrastructure_reasons(reasons, %{kind: :public_key_infrastructure} = record) do
    reasons
    |> add_unless(flag(record, :certification_authority), :certification_authority_absent)
    |> add_unless(flag(record, :registration_authority), :registration_authority_absent)
    |> add_unless(flag(record, :certificate_holders), :certificate_holders_absent)
    |> add_unless(flag(record, :validating_clients), :validating_clients_absent)
    |> add_unless(flag(record, :repository), :repository_absent)
    |> add_unless(flag(record, :identity_bound), :identity_unbound)
    |> add_unless(flag(record, :authority_trusted), :authority_untrusted)
    |> add_unless(flag(record, :revocation_checked), :revocation_unchecked)
  end

  defp infrastructure_reasons(reasons, _record), do: reasons

  @deny_reasons [
    :block_size_unsupported,
    :key_size_unsupported,
    :key_below_minimum,
    :trapdoor_absent,
    :problem_tractable,
    :private_key_derivable,
    :agreement_claimed_as_encryption,
    :exchange_unauthenticated,
    :digest_absent,
    :private_key_signature_absent,
    :digests_mismatch,
    :signature_claimed_for_confidentiality,
    :digest_below_minimum,
    :certificate_absent,
    :authority_untrusted,
    :warning_after_execution,
    :pre_shared_key_absent,
    :shared_key_names_individual,
    :session_key_unprotected,
    :bulk_cipher_absent,
    :key_below_equivalence,
    :certification_authority_absent,
    :identity_unbound,
    :revocation_unchecked
  ]

  defp decide(reasons) do
    cond do
      Enum.any?(reasons, &(&1 in @deny_reasons)) -> :deny
      reasons == [] -> :allow
      true -> :hold
    end
  end

  defp count_decision(records, decision), do: Enum.count(records, &(&1.decision == decision))
  defp add_unless(reasons, true, _reason), do: reasons
  defp add_unless(reasons, false, reason), do: reasons ++ [reason]
  defp add_if(reasons, true, reason), do: reasons ++ [reason]
  defp add_if(reasons, false, _reason), do: reasons
end
