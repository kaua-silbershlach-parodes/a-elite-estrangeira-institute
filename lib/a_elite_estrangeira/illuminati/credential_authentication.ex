defmodule AEliteEstrangeira.Illuminati.CredentialAuthentication do
  @moduledoc """
  Deterministic credential authentication defense.

  A reusable secret is the weakest proof: people choose
  predictable values, reuse one secret across unrelated systems
  and write down secrets that are hard to remember. Length wins
  over decoration, so a long passphrase outranks a short complex
  string, and a checker that demands symbols must not reject it.

  Guessing runs against a live system and is bounded by lockout
  and rate limits. Cracking runs offline against stolen hashes:
  dictionary candidates are tried exactly as listed, hybrid
  candidates mutate a listed base with a short suffix, brute
  force enumerates the whole space, and precomputed tables trade
  storage for lookup speed. A unique random salt per credential
  defeats precomputation and makes identical secrets store
  differently; a slow derivation raises the cost of every guess.

  One-time and dynamic codes die on use or at the end of their
  window, synchronous codes by time and asynchronous codes by
  counter. Tokens carry the possession factor in hardware, in
  software or out of band to a registered destination only.

  Biometrics verify a claimed identity against an enrolled
  template, never a raw sample. Every modality trades false
  accepts against false rejects; the crossover point where the
  two rates meet compares devices, and a stricter threshold
  buys fewer false accepts with more false rejects. Templates
  cannot be reissued like secrets, so they stay hashed,
  encrypted, audited and deletable, with a fallback path for
  anyone unable to use the chosen modality.
  """

  @password_types [:one_time, :static, :dynamic]
  @attack_types [:guessing, :dictionary, :hybrid, :brute_force, :precomputed_table]
  @token_types [:smart_card, :hardware, :software, :out_of_band]
  @modalities [:fingerprint, :palm, :hand_geometry, :voice, :retina, :iris, :face]
  @factor_categories [:know, :have, :are, :somewhere]
  @fast_algorithms [:md5, :sha1, :sha256, :sha512]
  @slow_algorithms [:argon2id, :bcrypt, :scrypt, :pbkdf2]
  @max_records 10_000

  @password_profiles %{
    one_time: %{
      reusable: false,
      validity: :single_use_or_short_window,
      replay_value: :none_after_use,
      origin: :system_generated,
      strength: 5
    },
    static: %{
      reusable: true,
      validity: :until_changed_or_expired,
      replay_value: :full_until_changed,
      origin: :user_chosen_or_system_generated,
      strength: 2
    },
    dynamic: %{
      reusable: false,
      validity: :single_generation,
      replay_value: :none_after_use,
      origin: :generating_device,
      strength: 4
    }
  }

  @attack_profiles %{
    guessing: %{
      online: true,
      needs_stolen_hashes: false,
      mutates_candidates: false,
      precomputation: false,
      guaranteed_eventual_success: false,
      bounded_by: [:lockout, :rate_limit],
      speed: :slow
    },
    dictionary: %{
      online: false,
      needs_stolen_hashes: true,
      mutates_candidates: false,
      precomputation: false,
      guaranteed_eventual_success: false,
      bounded_by: [:salt, :slow_derivation, :unpredictable_secret],
      speed: :fastest
    },
    hybrid: %{
      online: false,
      needs_stolen_hashes: true,
      mutates_candidates: true,
      precomputation: false,
      guaranteed_eventual_success: false,
      bounded_by: [:salt, :slow_derivation, :long_passphrase],
      speed: :fast
    },
    brute_force: %{
      online: false,
      needs_stolen_hashes: true,
      mutates_candidates: false,
      precomputation: false,
      guaranteed_eventual_success: true,
      bounded_by: [:length, :charset_size, :slow_derivation],
      speed: :slowest
    },
    precomputed_table: %{
      online: false,
      needs_stolen_hashes: true,
      mutates_candidates: false,
      precomputation: true,
      guaranteed_eventual_success: false,
      bounded_by: [:unique_salt],
      speed: :lookup
    }
  }

  @token_profiles %{
    smart_card: %{
      on_chip_processing: true,
      stores_keys_or_certificates: true,
      device_bound: true,
      delivery: :physical_possession,
      strength: 5
    },
    hardware: %{
      on_chip_processing: false,
      stores_keys_or_certificates: true,
      device_bound: true,
      delivery: :physical_possession,
      strength: 4
    },
    software: %{
      on_chip_processing: false,
      stores_keys_or_certificates: true,
      device_bound: false,
      delivery: :application,
      strength: 3
    },
    out_of_band: %{
      on_chip_processing: false,
      stores_keys_or_certificates: false,
      device_bound: false,
      delivery: :registered_destination_only,
      strength: 2
    }
  }

  @modality_profiles %{
    fingerprint: %{
      intrusiveness: :low,
      capture: :contact,
      enrollment: :minutes,
      authentication: :seconds,
      forgery_resistance: :medium,
      health_disclosure_risk: false,
      hygiene_concern: true
    },
    palm: %{
      intrusiveness: :low,
      capture: :contact_or_near,
      enrollment: :minutes,
      authentication: :seconds,
      forgery_resistance: :medium,
      health_disclosure_risk: false,
      hygiene_concern: true
    },
    hand_geometry: %{
      intrusiveness: :low,
      capture: :contact,
      enrollment: :minutes,
      authentication: :seconds,
      forgery_resistance: :low,
      health_disclosure_risk: false,
      hygiene_concern: true
    },
    voice: %{
      intrusiveness: :low,
      capture: :remote,
      enrollment: :minutes,
      authentication: :seconds,
      forgery_resistance: :low,
      health_disclosure_risk: false,
      hygiene_concern: false
    },
    retina: %{
      intrusiveness: :high,
      capture: :close_contact,
      enrollment: :minutes,
      authentication: :seconds,
      forgery_resistance: :high,
      health_disclosure_risk: true,
      hygiene_concern: true
    },
    iris: %{
      intrusiveness: :low,
      capture: :passive_remote,
      enrollment: :minutes,
      authentication: :seconds,
      forgery_resistance: :high,
      health_disclosure_risk: false,
      hygiene_concern: false
    },
    face: %{
      intrusiveness: :low,
      capture: :remote,
      enrollment: :minutes,
      authentication: :seconds,
      forgery_resistance: :medium,
      health_disclosure_risk: false,
      hygiene_concern: false
    }
  }

  def password_types, do: @password_types
  def attack_types, do: @attack_types
  def token_types, do: @token_types
  def modalities, do: @modalities
  def factor_categories, do: @factor_categories

  def password_profile(type) when type in @password_types do
    {:ok, Map.put(@password_profiles[type], :type, type)}
  end

  def password_profile(_type), do: {:error, :unknown_password_type}

  def attack_profile(type) when type in @attack_types do
    {:ok, Map.put(@attack_profiles[type], :type, type)}
  end

  def attack_profile(_type), do: {:error, :unknown_attack_type}

  def token_profile(type) when type in @token_types do
    {:ok, Map.put(@token_profiles[type], :type, type)}
  end

  def token_profile(_type), do: {:error, :unknown_token_type}

  def modality_profile(modality) when modality in @modalities do
    {:ok, Map.put(@modality_profiles[modality], :modality, modality)}
  end

  def modality_profile(_modality), do: {:error, :unknown_modality}

  def classify_attack(%{} = traits) do
    online = Map.get(traits, :online, false)
    mutates = Map.get(traits, :mutates_candidates, false)
    precomputed = Map.get(traits, :precomputation, false)
    exhaustive = Map.get(traits, :exhaustive, false)

    type =
      cond do
        online -> :guessing
        precomputed -> :precomputed_table
        exhaustive -> :brute_force
        mutates -> :hybrid
        true -> :dictionary
      end

    attack_profile(type)
  end

  def classify_attack(_traits), do: {:error, :invalid_request}

  def lockout_state(%{} = record) do
    failures = Map.get(record, :failed_attempts)
    maximum = Map.get(record, :max_attempts)
    window = Map.get(record, :window_seconds)
    lock = Map.get(record, :lock_seconds)
    since_first = Map.get(record, :seconds_since_first_failure, 0)
    since_lock = Map.get(record, :seconds_since_lock)

    cond do
      not valid_count?(failures) or not positive?(maximum) ->
        {:error, :invalid_request}

      not positive?(window) or not positive?(lock) ->
        {:error, :invalid_request}

      is_integer(since_lock) and since_lock < lock ->
        {:ok,
         %{
           state: :locked,
           remaining_lock_seconds: lock - since_lock,
           attempts_remaining: 0,
           next_action: :wait_or_administrator_reset
         }}

      since_first > window ->
        {:ok,
         %{
           state: :open,
           remaining_lock_seconds: 0,
           attempts_remaining: maximum,
           counter_reset: true,
           next_action: :allow_attempt
         }}

      failures >= maximum ->
        {:ok,
         %{
           state: :locked,
           remaining_lock_seconds: lock,
           attempts_remaining: 0,
           next_action: :wait_or_administrator_reset
         }}

      true ->
        {:ok,
         %{
           state: :open,
           remaining_lock_seconds: 0,
           attempts_remaining: maximum - failures,
           counter_reset: false,
           next_action: :allow_attempt
         }}
    end
  end

  def lockout_state(_record), do: {:error, :invalid_request}

  def strength(%{} = secret) do
    length = Map.get(secret, :length)
    charset = Map.get(secret, :charset_size)

    if positive?(length) and is_integer(charset) and charset >= 2 do
      bits = length * :math.log2(charset)
      dictionary = Map.get(secret, :dictionary_word, false)
      suffix = Map.get(secret, :hybrid_suffix_length, 0)
      words = Map.get(secret, :passphrase_words, 0)
      reused = Map.get(secret, :reused_across_systems, false)
      personal = Map.get(secret, :derived_from_personal_data, false)
      written = Map.get(secret, :written_down, false)

      effective =
        bits
        |> cap_if(dictionary and suffix in 0..3, 28.0)
        |> cap_if(personal, 20.0)

      findings =
        []
        |> add_if(dictionary and suffix == 0, :dictionary_word)
        |> add_if(dictionary and suffix in 1..3, :hybrid_vulnerable)
        |> add_if(personal, :personal_data_derived)
        |> add_if(reused, :reused_across_systems)
        |> add_if(written, :written_down)
        |> add_if(words >= 4 and length >= 20, :passphrase_length_advantage)

      tier =
        cond do
          effective < 28 -> :trivial
          effective < 50 -> :weak
          effective < 80 -> :moderate
          effective < 110 -> :strong
          true -> :infeasible_to_brute_force
        end

      verdict =
        cond do
          reused or personal -> :reject
          tier in [:trivial, :weak] -> :reject
          written -> :accept_with_warning
          true -> :accept
        end

      {:ok,
       %{
         entropy_bits: Float.round(effective, 2),
         raw_entropy_bits: Float.round(bits, 2),
         tier: tier,
         findings: findings,
         verdict: verdict,
         length_dominates_decoration: words >= 4
       }}
    else
      {:error, :invalid_request}
    end
  end

  def strength(_secret), do: {:error, :invalid_request}

  def brute_force_estimate(%{} = record) do
    length = Map.get(record, :length)
    charset = Map.get(record, :charset_size)
    rate = Map.get(record, :guesses_per_second)

    if positive?(length) and is_integer(charset) and charset >= 2 and positive_number?(rate) do
      space = :math.pow(charset, length)
      max_seconds = space / rate
      expected_seconds = max_seconds / 2

      tier =
        cond do
          max_seconds < 3_600 -> :trivial
          max_seconds < 86_400 * 30 -> :weak
          max_seconds < 86_400 * 365 * 10 -> :moderate
          true -> :infeasible
        end

      {:ok,
       %{
         search_space: round(space),
         max_seconds: max_seconds,
         expected_seconds: expected_seconds,
         guaranteed_eventual_success: true,
         tier: tier
       }}
    else
      {:error, :invalid_request}
    end
  end

  def brute_force_estimate(_record), do: {:error, :invalid_request}

  def hybrid_variants(%{} = record) do
    words = Map.get(record, :dictionary_words)
    suffix_length = Map.get(record, :suffix_length)
    suffix_charset = Map.get(record, :suffix_charset_size, 10)

    if positive?(words) and suffix_length in 1..3 and positive?(suffix_charset) do
      per_word = round(:math.pow(suffix_charset, suffix_length))

      {:ok,
       %{
         variants_per_word: per_word,
         total_candidates: words * per_word,
         mutation_customizable: true
       }}
    else
      {:error, :invalid_request}
    end
  end

  def hybrid_variants(_record), do: {:error, :invalid_request}

  def salt_audit(records) when is_list(records) and length(records) <= @max_records do
    if Enum.all?(records, &is_map/1) do
      hashes = Enum.map(records, &Map.get(&1, :hash_fingerprint))
      salts = Enum.map(records, &Map.get(&1, :salt_fingerprint))

      findings =
        []
        |> add_if(Enum.any?(salts, &is_nil/1), :missing_salt)
        |> add_if(duplicated?(Enum.reject(salts, &is_nil/1)), :duplicate_salt)
        |> add_if(duplicated?(Enum.reject(hashes, &is_nil/1)), :identical_hash_across_accounts)
        |> add_if(
          Enum.any?(records, &(Map.get(&1, :algorithm) in @fast_algorithms)),
          :fast_hash_algorithm
        )
        |> add_if(
          Enum.any?(
            records,
            &(Map.get(&1, :algorithm) not in (@fast_algorithms ++ @slow_algorithms))
          ),
          :unknown_algorithm
        )

      severity =
        cond do
          :missing_salt in findings or :identical_hash_across_accounts in findings -> :critical
          findings != [] -> :high
          true -> :none
        end

      {:ok,
       %{
         records: length(records),
         findings: findings,
         severity: severity,
         identical_secrets_store_differently:
           :missing_salt not in findings and :duplicate_salt not in findings
       }}
    else
      {:error, :invalid_request}
    end
  end

  def salt_audit(_records), do: {:error, :invalid_request}

  def precomputation_risk(%{} = record) do
    salted = not is_nil(Map.get(record, :salt_fingerprint))
    unique_salt = Map.get(record, :unique_salt, salted)
    algorithm = Map.get(record, :algorithm)
    short_or_common = Map.get(record, :short_or_common, false)

    {risk, coverage_probability} =
      cond do
        salted and unique_salt and algorithm in @slow_algorithms -> {:negligible, 0.0}
        salted and unique_salt -> {:low, 0.01}
        not salted and algorithm in @fast_algorithms and short_or_common -> {:high, 0.9}
        not salted -> {:elevated, 0.5}
        true -> {:moderate, 0.1}
      end

    {:ok,
     %{
       risk: risk,
       coverage_probability: coverage_probability,
       certainty: false,
       separate_table_per_salt_required: salted and unique_salt,
       remediation:
         if(risk in [:high, :elevated],
           do: :unique_salt_and_slow_derivation,
           else: :none
         )
     }}
  end

  def precomputation_risk(_record), do: {:error, :invalid_request}

  def mfa_decision(%{} = record) do
    categories = Map.get(record, :verified_categories, [])
    compromised = Map.get(record, :password_compromised, false)

    if is_list(categories) and Enum.all?(categories, &(&1 in @factor_categories)) do
      distinct = Enum.uniq(categories)

      cond do
        compromised and length(distinct) < 2 ->
          {:ok, %{decision: :deny, reason: :compromised_password_without_second_factor}}

        length(distinct) >= 2 ->
          {:ok,
           %{
             decision: :allow,
             distinct_categories: distinct,
             compromised_password_alone_insufficient: compromised
           }}

        true ->
          {:ok, %{decision: :deny, reason: :single_factor_only}}
      end
    else
      {:error, :invalid_request}
    end
  end

  def mfa_decision(_record), do: {:error, :invalid_request}

  def otp_evaluate(%{} = record) do
    mode = Map.get(record, :mode)
    match = Map.get(record, :code_matches, false)
    used = Map.get(record, :already_used, false)

    cond do
      mode not in [:synchronous, :asynchronous] ->
        {:error, :invalid_request}

      used ->
        {:ok, %{decision: :deny, reason: :code_already_consumed, replay_blocked: true}}

      not match ->
        {:ok, %{decision: :deny, reason: :code_mismatch}}

      mode == :synchronous ->
        window = Map.get(record, :code_window)
        current = Map.get(record, :current_window)
        skew = Map.get(record, :allowed_skew_windows, 0)

        if is_integer(window) and is_integer(current) and valid_count?(skew) do
          if abs(current - window) <= skew do
            {:ok, %{decision: :allow, consume_code: true, validity: :time_window}}
          else
            {:ok,
             %{decision: :deny, reason: :outside_time_window, next_action: :request_next_code}}
          end
        else
          {:error, :invalid_request}
        end

      mode == :asynchronous ->
        counter = Map.get(record, :code_counter)
        expected = Map.get(record, :expected_counter)
        registered = Map.get(record, :destination_registered, true)
        pre_generated = Map.get(record, :pre_generated, false)

        cond do
          not registered ->
            {:ok, %{decision: :deny, reason: :unregistered_destination}}

          not is_integer(counter) or not is_integer(expected) ->
            {:error, :invalid_request}

          counter < expected ->
            {:ok, %{decision: :deny, reason: :counter_already_passed, replay_blocked: true}}

          true ->
            {:ok,
             %{
               decision: :allow,
               consume_code: true,
               advance_counter_to: counter + 1,
               validity: :until_used,
               pre_generated: pre_generated,
               store_hash_only: true
             }}
        end
    end
  end

  def otp_evaluate(_record), do: {:error, :invalid_request}

  def biometric_metrics(%{} = record) do
    false_accepts = Map.get(record, :false_accepts)
    impostor = Map.get(record, :impostor_attempts)
    false_rejects = Map.get(record, :false_rejects)
    genuine = Map.get(record, :genuine_attempts)

    if valid_count?(false_accepts) and positive?(impostor) and
         valid_count?(false_rejects) and positive?(genuine) and
         false_accepts <= impostor and false_rejects <= genuine do
      far = false_accepts / impostor
      frr = false_rejects / genuine

      {:ok,
       %{
         false_accept_rate: far,
         false_reject_rate: frr,
         crossover_gap: abs(far - frr),
         at_crossover: far == frr,
         security_bias: if(far <= frr, do: :favors_security, else: :favors_convenience)
       }}
    else
      {:error, :invalid_request}
    end
  end

  def biometric_metrics(_record), do: {:error, :invalid_request}

  def crossover(samples) when is_list(samples) and samples != [] do
    if Enum.all?(samples, fn sample ->
         is_map(sample) and is_number(Map.get(sample, :threshold)) and
           is_number(Map.get(sample, :false_accept_rate)) and
           is_number(Map.get(sample, :false_reject_rate))
       end) do
      best =
        Enum.min_by(samples, fn sample ->
          abs(sample.false_accept_rate - sample.false_reject_rate)
        end)

      estimate = (best.false_accept_rate + best.false_reject_rate) / 2

      {:ok,
       %{
         threshold: best.threshold,
         crossover_error_rate: estimate,
         false_accept_rate: best.false_accept_rate,
         false_reject_rate: best.false_reject_rate,
         exact: best.false_accept_rate == best.false_reject_rate,
         compares_devices: true
       }}
    else
      {:error, :invalid_request}
    end
  end

  def crossover(_samples), do: {:error, :invalid_request}

  def sensitivity_direction(change) when change in [:increase, :decrease] do
    case change do
      :increase ->
        {:ok,
         %{
           false_accept_rate: :decreases,
           false_reject_rate: :increases,
           favors: :security
         }}

      :decrease ->
        {:ok,
         %{
           false_accept_rate: :increases,
           false_reject_rate: :decreases,
           favors: :convenience
         }}
    end
  end

  def sensitivity_direction(_change), do: {:error, :invalid_request}

  def biometric_policy(%{} = record) do
    modality = Map.get(record, :modality)
    far = Map.get(record, :false_accept_rate)
    frr = Map.get(record, :false_reject_rate)
    auth_seconds = Map.get(record, :authentication_seconds)
    fallback = Map.get(record, :fallback_available, false)
    storage = Map.get(record, :template_storage)
    enrolled = Map.get(record, :enrolled, false)
    claimed_match = Map.get(record, :claimed_identity_matches, false)
    score = Map.get(record, :match_score)
    threshold = Map.get(record, :match_threshold)

    cond do
      modality not in @modalities ->
        {:error, :unknown_modality}

      not (is_number(far) and is_number(frr) and is_number(auth_seconds)) ->
        {:error, :invalid_request}

      storage == :raw_sample ->
        {:ok, %{decision: :deny, reason: :raw_biometric_storage_forbidden}}

      not enrolled ->
        {:ok, %{decision: :deny, reason: :not_enrolled}}

      not claimed_match ->
        {:ok, %{decision: :deny, reason: :identity_claim_mismatch}}

      is_number(score) and is_number(threshold) and score < threshold ->
        {:ok, %{decision: :deny, reason: :below_match_threshold}}

      far > 0.001 ->
        {:ok, %{decision: :deny, reason: :false_accept_rate_too_high}}

      frr > 0.05 ->
        {:ok, %{decision: :deny, reason: :false_reject_rate_too_high}}

      auth_seconds > 10 ->
        {:ok, %{decision: :deny, reason: :authentication_too_slow}}

      not fallback ->
        {:ok, %{decision: :deny, reason: :fallback_required}}

      true ->
        {:ok,
         %{
           decision: :allow,
           modality: modality,
           template_storage: storage,
           template_revocable: true,
           template_reissuable_like_secret: false,
           audit_required: true,
           purpose_limited: @modality_profiles[modality].health_disclosure_risk
         }}
    end
  end

  def biometric_policy(_record), do: {:error, :invalid_request}

  def evaluate(%{} = record) do
    with {:ok, strength} <- strength(Map.get(record, :secret, %{})),
         {:ok, mfa} <- mfa_decision(Map.get(record, :factors, %{})),
         {:ok, lockout} <- lockout_state(Map.get(record, :lockout, %{})) do
      decision =
        cond do
          lockout.state == :locked -> :deny_locked
          strength.verdict == :reject -> :deny_weak_credential
          mfa.decision == :deny -> :deny_single_factor
          true -> :allow
        end

      {:ok, %{decision: decision, strength: strength, mfa: mfa, lockout: lockout}}
    end
  end

  def evaluate(_record), do: {:error, :invalid_request}

  defp cap_if(value, true, cap), do: min(value, cap)
  defp cap_if(value, false, _cap), do: value

  defp add_if(list, true, item), do: list ++ [item]
  defp add_if(list, false, _item), do: list

  defp duplicated?(values), do: length(values) != length(Enum.uniq(values))

  defp valid_count?(value), do: is_integer(value) and value >= 0
  defp positive?(value), do: is_integer(value) and value > 0
  defp positive_number?(value), do: is_number(value) and value > 0
end
