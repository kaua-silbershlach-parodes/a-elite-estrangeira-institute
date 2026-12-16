defmodule AEliteEstrangeira.Illuminati.CipherSystems do
  @moduledoc """
  Deterministic cipher system and symmetric algorithm decision.

  A block cipher transforms fixed size chunks, while a stream
  cipher transforms a continuous flow bit by bit or byte by
  byte. Every mechanism is judged against four goals:
  confidentiality, data integrity, authentication and
  non repudiation. Non repudiation is a composition, never a
  single property: authentication and integrity must both
  hold, so a signed record proves origin and unaltered
  content together and the signer cannot later deny it.

  Three system types cover the field. A symmetric system uses
  one shared secret key to encrypt and decrypt, an asymmetric
  system uses a key pair where each key reverses only its
  partner, and a hash function is a keyless one way
  transformation producing a fixed length digest. Symmetric
  and asymmetric systems serve confidentiality, a hash serves
  integrity, and asymmetric signing over a hash serves non
  repudiation. A claim that maps a mechanism to a goal it
  cannot serve is rejected, such as a hash alone claimed for
  confidentiality.

  A symmetric system is fast and uses a single session key,
  but a shared key cannot distinguish which holder acted, so
  it provides no non repudiation. Its weakness is secure key
  creation and distribution, and exposure grows with every
  additional holder of the same secret. Distribution runs
  through a pre shared secret, asymmetric key wrapping, or a
  key agreement exchange, and the hybrid pattern combines
  the strengths: the asymmetric mechanism establishes or
  transports the symmetric session key, the symmetric cipher
  carries bulk data at speed, and signing keeps the
  authentication and non repudiation roles.

  An asymmetric private key is never shared and never
  derivable from the public key. The mechanism is slow for
  bulk data, so it protects session keys, authenticates and
  signs instead of carrying content. No pre shared secret is
  needed, and the public key is distributed widely through a
  certificate over a trusted channel, with custody of the
  private key and provenance of the certificate both proven.

  A hash function maps arbitrary input to a fixed length
  digest for integrity, so any alteration changes the
  fingerprint. A keyed hash combines the digest with a shared
  secret for authentication. A minimal input change must
  change the digest, collisions exist by counting alone, and
  a sound function makes collision search infeasible with
  uniform distribution. Legacy digests of 128 and 160 bits
  are rejected for security integrity in favour of the
  256 and 512 bit family.

  Block modes decide how blocks relate. Electronic codebook
  maps identical plaintext blocks to identical ciphertext
  blocks and leaks patterns, with no initialization vector
  and no error propagation. Cipher block chaining feeds each
  ciphertext block into the next under an unpredictable
  initialization vector and propagates errors. Output
  feedback and counter mode run as streams without error
  propagation, counter mode demanding a unique counter value
  per block under one key, while cipher feedback runs as a
  stream with error propagation. Every mode except codebook
  requires its vector or counter present, unpredictable and
  unique per key and message.

  A legacy 64 bit block cipher with a 56 bit effective key
  is too small against brute force and is rejected for
  sensitive data. Double encryption falls to a meet in the
  middle attack far below its nominal strength, and triple
  encryption in encrypt decrypt encrypt sequence is the
  legacy interim: one key gains nothing over the single
  cipher, two keys give about 80 bits of effective strength
  and three keys about 112 bits, always slow and never
  preferred for new use. A 128 bit key legacy alternative
  with a 64 bit block stays encumbered and slower than the
  modern standard.

  The modern symmetric standard fixes a 128 bit block with
  128, 192 or 256 bit keys and 10, 12 or 14 rounds by key
  size, publicly defined, freely usable and efficient in
  hardware and software. Each round substitutes bytes for
  confusion, shifts rows and mixes columns for diffusion,
  and adds the round subkey by exclusive or, operating on
  the block as a state matrix. Selection rejects the legacy
  ciphers for new use, warns on the interim, and prefers the
  modern parameters exactly as specified.
  """

  @kinds [
    :cipher_goals,
    :symmetric_system,
    :hybrid_system,
    :asymmetric_system,
    :hash_function,
    :block_mode,
    :legacy_cipher,
    :modern_cipher
  ]
  @system_types [:symmetric, :asymmetric, :hash]
  @goals [:confidentiality, :integrity, :authentication, :non_repudiation]
  @distributions [:pre_shared, :asymmetric_wrap, :key_agreement]
  @algorithms [:des, :double_des, :triple_des, :idea, :aes, :md4, :md5, :sha1, :sha256, :sha512]
  @modes [:ecb, :cbc, :ofb, :cfb, :ctr]
  @boolean_fields [
    :authenticated,
    :integrity_verified,
    :signed_record,
    :signer_known,
    :digest_present,
    :timestamp_present,
    :session_key,
    :key_distribution_secure,
    :bulk_data,
    :asymmetric_establishes_key,
    :symmetric_carries_bulk,
    :signing_present,
    :private_key_shared,
    :private_key_derivable,
    :private_key_custody,
    :certificate_trusted,
    :bulk_with_asymmetric,
    :keyed_hash,
    :shared_secret,
    :avalanche,
    :collision_resistant,
    :uniform_distribution,
    :sensitive_data,
    :structured_data,
    :iv_present,
    :iv_unpredictable,
    :iv_unique,
    :counter_unique,
    :counter_monotonic,
    :keys_distinct,
    :new_use,
    :migration_planned,
    :publicly_defined,
    :free_use,
    :efficient,
    :confusion,
    :diffusion,
    :round_key_added
  ]
  @max_records 64
  @max_holders 100_000
  @aes_rounds %{128 => 10, 192 => 12, 256 => 14}
  @mode_properties %{
    ecb: %{stream: false, iv_required: false, error_propagation: false, parallel: true},
    cbc: %{stream: false, iv_required: true, error_propagation: true, parallel: false},
    ofb: %{stream: true, iv_required: true, error_propagation: false, parallel: false},
    cfb: %{stream: true, iv_required: true, error_propagation: true, parallel: false},
    ctr: %{stream: true, iv_required: true, error_propagation: false, parallel: true}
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
           legacy: Enum.count(evaluated, &(&1.status in [:legacy, :rejected]))
         }
       }}
    else
      _ -> {:error, :invalid_request}
    end
  end

  def evaluate(_request), do: {:error, :invalid_request}

  @spec mode_properties(atom()) :: map() | nil
  def mode_properties(mode), do: Map.get(@mode_properties, mode)

  @spec effective_strength(atom(), integer(), integer()) :: integer()
  def effective_strength(:des, _key_bits, _keying_option), do: 56
  def effective_strength(:double_des, _key_bits, _keying_option), do: 57
  def effective_strength(:triple_des, _key_bits, 1), do: 56
  def effective_strength(:triple_des, _key_bits, 2), do: 80
  def effective_strength(:triple_des, _key_bits, 3), do: 112
  def effective_strength(:idea, _key_bits, _keying_option), do: 128
  def effective_strength(:aes, key_bits, _keying_option), do: key_bits
  def effective_strength(_algorithm, key_bits, _keying_option), do: key_bits

  defp valid_record?(%{} = record) do
    Map.get(record, :kind) in @kinds and
      Map.get(record, :system_type, :symmetric) in @system_types and
      Map.get(record, :goal, :confidentiality) in @goals and
      Map.get(record, :distribution, :asymmetric_wrap) in @distributions and
      Map.get(record, :algorithm, :aes) in @algorithms and
      Map.get(record, :mode, :cbc) in @modes and
      level?(Map.get(record, :key_bits, 0), 4096) and
      level?(Map.get(record, :block_bits, 0), 4096) and
      level?(Map.get(record, :digest_bits, 0), 4096) and
      level?(Map.get(record, :rounds, 0), 256) and
      level?(Map.get(record, :holders, 0), @max_holders) and
      Map.get(record, :keying_option, 3) in [1, 2, 3] and
      Enum.all?(@boolean_fields, fn field -> is_boolean(Map.get(record, field, false)) end)
  end

  defp valid_record?(_record), do: false
  defp level?(value, max), do: is_integer(value) and value >= 0 and value <= max
  defp flag(record, field), do: Map.get(record, field, false)

  defp evaluate_record(record) do
    reasons =
      []
      |> goal_reasons(record)
      |> symmetric_reasons(record)
      |> hybrid_reasons(record)
      |> asymmetric_reasons(record)
      |> hash_reasons(record)
      |> mode_reasons(record)
      |> legacy_reasons(record)
      |> modern_reasons(record)

    algorithm = Map.get(record, :algorithm, :aes)
    key_bits = Map.get(record, :key_bits, 0)

    %{
      kind: record.kind,
      algorithm: algorithm,
      mode: Map.get(record, :mode, :cbc),
      status: status(algorithm, record.kind),
      effective_strength:
        effective_strength(algorithm, key_bits, Map.get(record, :keying_option, 3)),
      decision: decide(reasons),
      reasons: reasons,
      score: max(0, 100 - 10 * length(reasons))
    }
  end

  defp status(:aes, :modern_cipher), do: :preferred
  defp status(:sha256, :hash_function), do: :preferred
  defp status(:sha512, :hash_function), do: :preferred
  defp status(:triple_des, _record), do: :legacy
  defp status(:idea, _record), do: :legacy

  defp status(algorithm, _record) when algorithm in [:des, :double_des, :md4, :md5, :sha1],
    do: :rejected

  defp status(_algorithm, _record), do: :legacy

  defp goal_reasons(reasons, %{kind: :cipher_goals} = record) do
    system_type = Map.get(record, :system_type, :symmetric)
    goal = Map.get(record, :goal, :confidentiality)

    reasons
    |> add_if(
      system_type == :hash and goal == :confidentiality,
      :hash_claimed_for_confidentiality
    )
    |> add_if(system_type == :symmetric and goal == :non_repudiation, :shared_key_non_repudiation)
    |> add_if(
      goal == :non_repudiation and not flag(record, :authenticated),
      :non_repudiation_without_authentication
    )
    |> add_if(
      goal == :non_repudiation and not flag(record, :integrity_verified),
      :non_repudiation_without_integrity
    )
    |> add_if(goal == :non_repudiation and not flag(record, :signed_record), :unsigned_record)
    |> add_if(flag(record, :signed_record) and not flag(record, :signer_known), :signer_unknown)
    |> add_if(flag(record, :signed_record) and not flag(record, :digest_present), :digest_absent)
    |> add_if(
      flag(record, :signed_record) and not flag(record, :timestamp_present),
      :timestamp_absent
    )
  end

  defp goal_reasons(reasons, _record), do: reasons

  defp symmetric_reasons(reasons, %{kind: :symmetric_system} = record) do
    holders = Map.get(record, :holders, 0)

    reasons
    |> add_unless(flag(record, :session_key), :session_key_absent)
    |> add_unless(flag(record, :key_distribution_secure), :key_distribution_insecure)
    |> add_if(holders > 2, :shared_secret_exposure_grows)
    |> add_if(holders == 0, :holders_unknown)
  end

  defp symmetric_reasons(reasons, _record), do: reasons

  defp hybrid_reasons(reasons, %{kind: :hybrid_system} = record) do
    reasons
    |> add_unless(flag(record, :asymmetric_establishes_key), :key_establishment_absent)
    |> add_unless(flag(record, :symmetric_carries_bulk), :bulk_cipher_absent)
    |> add_unless(flag(record, :signing_present), :signing_absent)
    |> add_if(flag(record, :bulk_with_asymmetric), :bulk_data_on_asymmetric)
  end

  defp hybrid_reasons(reasons, _record), do: reasons

  defp asymmetric_reasons(reasons, %{kind: :asymmetric_system} = record) do
    reasons
    |> add_if(flag(record, :private_key_shared), :private_key_shared)
    |> add_if(flag(record, :private_key_derivable), :private_key_derivable)
    |> add_unless(flag(record, :private_key_custody), :private_key_custody_absent)
    |> add_unless(flag(record, :certificate_trusted), :certificate_untrusted)
    |> add_if(flag(record, :bulk_with_asymmetric), :bulk_data_on_asymmetric)
  end

  defp asymmetric_reasons(reasons, _record), do: reasons

  defp hash_reasons(reasons, %{kind: :hash_function} = record) do
    algorithm = Map.get(record, :algorithm, :sha256)
    digest_bits = Map.get(record, :digest_bits, 0)

    reasons
    |> add_if(algorithm in [:md4, :md5, :sha1], :legacy_digest_rejected)
    |> add_if(digest_bits > 0 and digest_bits < 256, :digest_below_minimum)
    |> add_unless(flag(record, :avalanche), :avalanche_absent)
    |> add_unless(flag(record, :collision_resistant), :collision_resistance_absent)
    |> add_unless(flag(record, :uniform_distribution), :distribution_not_uniform)
    |> add_if(flag(record, :keyed_hash) and not flag(record, :shared_secret), :keyed_hash_unkeyed)
    |> add_if(
      Map.get(record, :goal, :integrity) == :authentication and not flag(record, :keyed_hash),
      :unkeyed_hash_for_authentication
    )
  end

  defp hash_reasons(reasons, _record), do: reasons

  defp mode_reasons(reasons, %{kind: :block_mode} = record) do
    mode = Map.get(record, :mode, :cbc)
    properties = Map.fetch!(@mode_properties, mode)

    reasons
    |> add_if(mode == :ecb and flag(record, :structured_data), :codebook_pattern_leakage)
    |> add_if(mode == :ecb and flag(record, :sensitive_data), :codebook_on_sensitive_data)
    |> add_if(properties.iv_required and not flag(record, :iv_present), :iv_absent)
    |> add_if(
      properties.iv_required and mode != :ctr and not flag(record, :iv_unpredictable),
      :iv_predictable
    )
    |> add_if(properties.iv_required and not flag(record, :iv_unique), :iv_reused)
    |> add_if(mode == :ctr and not flag(record, :counter_unique), :counter_reused)
    |> add_if(mode == :ctr and not flag(record, :counter_monotonic), :counter_not_monotonic)
  end

  defp mode_reasons(reasons, _record), do: reasons

  defp legacy_reasons(reasons, %{kind: :legacy_cipher} = record) do
    algorithm = Map.get(record, :algorithm, :des)
    keying_option = Map.get(record, :keying_option, 3)

    reasons
    |> add_if(algorithm == :des and flag(record, :sensitive_data), :legacy_key_too_small)
    |> add_if(algorithm == :des and flag(record, :new_use), :legacy_cipher_new_use)
    |> add_if(algorithm == :double_des, :meet_in_the_middle_weakness)
    |> add_if(algorithm == :triple_des and keying_option == 1, :single_key_no_gain)
    |> add_if(
      algorithm == :triple_des and keying_option in [2, 3] and not flag(record, :keys_distinct),
      :keys_not_distinct
    )
    |> add_if(algorithm == :triple_des and flag(record, :new_use), :interim_cipher_new_use)
    |> add_if(algorithm == :idea and flag(record, :new_use), :encumbered_cipher_new_use)
    |> add_if(
      algorithm in [:des, :double_des, :triple_des, :idea] and
        not flag(record, :migration_planned),
      :migration_unplanned
    )
  end

  defp legacy_reasons(reasons, _record), do: reasons

  defp modern_reasons(reasons, %{kind: :modern_cipher} = record) do
    key_bits = Map.get(record, :key_bits, 0)
    block_bits = Map.get(record, :block_bits, 0)
    rounds = Map.get(record, :rounds, 0)

    reasons
    |> add_if(Map.get(record, :algorithm, :aes) != :aes, :modern_algorithm_unselected)
    |> add_if(block_bits != 128, :block_size_unsupported)
    |> add_if(key_bits not in [128, 192, 256], :key_size_unsupported)
    |> add_if(
      key_bits in [128, 192, 256] and rounds != Map.fetch!(@aes_rounds, key_bits),
      :round_count_mismatch
    )
    |> add_unless(flag(record, :publicly_defined), :definition_not_public)
    |> add_unless(flag(record, :free_use), :use_not_free)
    |> add_unless(flag(record, :efficient), :efficiency_unproven)
    |> add_unless(flag(record, :confusion), :confusion_absent)
    |> add_unless(flag(record, :diffusion), :diffusion_absent)
    |> add_unless(flag(record, :round_key_added), :round_key_absent)
  end

  defp modern_reasons(reasons, _record), do: reasons

  @deny_reasons [
    :hash_claimed_for_confidentiality,
    :shared_key_non_repudiation,
    :non_repudiation_without_authentication,
    :non_repudiation_without_integrity,
    :key_distribution_insecure,
    :private_key_shared,
    :private_key_derivable,
    :certificate_untrusted,
    :legacy_digest_rejected,
    :digest_below_minimum,
    :collision_resistance_absent,
    :codebook_pattern_leakage,
    :codebook_on_sensitive_data,
    :iv_absent,
    :iv_reused,
    :counter_reused,
    :legacy_key_too_small,
    :legacy_cipher_new_use,
    :meet_in_the_middle_weakness,
    :single_key_no_gain,
    :keys_not_distinct,
    :block_size_unsupported,
    :key_size_unsupported,
    :round_count_mismatch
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
