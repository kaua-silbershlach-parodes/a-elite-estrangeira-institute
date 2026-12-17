defmodule AEliteEstrangeira.Illuminati.CredentialAuthenticationTest do
  use ExUnit.Case, async: true

  alias AEliteEstrangeira.Illuminati.CredentialAuthentication, as: Auth

  test "catalogs are closed" do
    assert Auth.password_types() == [:one_time, :static, :dynamic]
    assert :precomputed_table in Auth.attack_types()
    assert :smart_card in Auth.token_types()
    assert :iris in Auth.modalities()
  end

  test "one-time and dynamic secrets have no replay value" do
    assert {:ok, %{reusable: false, replay_value: :none_after_use}} =
             Auth.password_profile(:one_time)

    assert {:ok, %{reusable: false, origin: :generating_device}} =
             Auth.password_profile(:dynamic)

    assert {:ok, %{reusable: true}} = Auth.password_profile(:static)
    assert {:error, :unknown_password_type} = Auth.password_profile(:shared)
  end

  test "dictionary and hybrid differ by mutation" do
    assert {:ok, %{mutates_candidates: false, speed: :fastest}} =
             Auth.attack_profile(:dictionary)

    assert {:ok, %{mutates_candidates: true}} = Auth.attack_profile(:hybrid)
    assert {:ok, %{type: :hybrid}} = Auth.classify_attack(%{mutates_candidates: true})
    assert {:ok, %{type: :dictionary}} = Auth.classify_attack(%{})
  end

  test "guessing is online and brute force eventually succeeds" do
    assert {:ok, %{online: true, needs_stolen_hashes: false}} =
             Auth.attack_profile(:guessing)

    assert {:ok, %{guaranteed_eventual_success: true, speed: :slowest}} =
             Auth.attack_profile(:brute_force)

    assert {:ok, %{type: :guessing}} = Auth.classify_attack(%{online: true})
    assert {:ok, %{type: :precomputed_table}} = Auth.classify_attack(%{precomputation: true})
  end

  test "lockout locks at threshold inside window" do
    assert {:ok, %{state: :locked, attempts_remaining: 0}} =
             Auth.lockout_state(%{
               failed_attempts: 5,
               max_attempts: 5,
               window_seconds: 600,
               lock_seconds: 900,
               seconds_since_first_failure: 60
             })
  end

  test "lockout counter resets after window" do
    assert {:ok, %{state: :open, counter_reset: true, attempts_remaining: 5}} =
             Auth.lockout_state(%{
               failed_attempts: 4,
               max_attempts: 5,
               window_seconds: 600,
               lock_seconds: 900,
               seconds_since_first_failure: 601
             })
  end

  test "lockout reports remaining lock time" do
    assert {:ok, %{state: :locked, remaining_lock_seconds: 300}} =
             Auth.lockout_state(%{
               failed_attempts: 5,
               max_attempts: 5,
               window_seconds: 600,
               lock_seconds: 900,
               seconds_since_lock: 600
             })

    assert {:error, :invalid_request} = Auth.lockout_state(%{failed_attempts: -1})
  end

  test "dictionary word with short suffix is hybrid vulnerable" do
    assert {:ok, %{verdict: :reject, findings: findings}} =
             Auth.strength(%{
               length: 9,
               charset_size: 62,
               dictionary_word: true,
               hybrid_suffix_length: 2
             })

    assert :hybrid_vulnerable in findings
  end

  test "long passphrase beats short decorated secret" do
    assert {:ok, passphrase} =
             Auth.strength(%{length: 28, charset_size: 27, passphrase_words: 5})

    assert {:ok, decorated} = Auth.strength(%{length: 8, charset_size: 94})
    assert passphrase.entropy_bits > decorated.entropy_bits
    assert passphrase.verdict == :accept
    assert :passphrase_length_advantage in passphrase.findings
  end

  test "reuse and personal derivation are rejected" do
    assert {:ok, %{verdict: :reject, findings: reused}} =
             Auth.strength(%{length: 20, charset_size: 62, reused_across_systems: true})

    assert :reused_across_systems in reused

    assert {:ok, %{verdict: :reject}} =
             Auth.strength(%{length: 20, charset_size: 62, derived_from_personal_data: true})
  end

  test "written down secret warns" do
    assert {:ok, %{verdict: :accept_with_warning}} =
             Auth.strength(%{length: 16, charset_size: 62, written_down: true})

    assert {:error, :invalid_request} = Auth.strength(%{length: 0, charset_size: 62})
  end

  test "brute force space grows with length and charset" do
    assert {:ok, pin} =
             Auth.brute_force_estimate(%{length: 4, charset_size: 10, guesses_per_second: 1_000})

    assert pin.tier == :trivial
    assert pin.search_space == 10_000

    assert {:ok, long} =
             Auth.brute_force_estimate(%{
               length: 16,
               charset_size: 62,
               guesses_per_second: 1_000_000_000
             })

    assert long.tier == :infeasible
    assert long.expected_seconds == long.max_seconds / 2
  end

  test "hybrid variants multiply per word" do
    assert {:ok, %{variants_per_word: 100, total_candidates: 1_000_000}} =
             Auth.hybrid_variants(%{dictionary_words: 10_000, suffix_length: 2})

    assert {:error, :invalid_request} =
             Auth.hybrid_variants(%{dictionary_words: 10, suffix_length: 9})
  end

  test "salt audit flags missing salt and identical hashes" do
    assert {:ok, %{severity: :critical, findings: findings}} =
             Auth.salt_audit([
               %{hash_fingerprint: "a", salt_fingerprint: nil, algorithm: :sha256},
               %{hash_fingerprint: "a", salt_fingerprint: "s1", algorithm: :sha256}
             ])

    assert :missing_salt in findings
    assert :identical_hash_across_accounts in findings
    assert :fast_hash_algorithm in findings
  end

  test "unique salts and slow derivation pass audit" do
    assert {:ok, %{severity: :none, findings: [], identical_secrets_store_differently: true}} =
             Auth.salt_audit([
               %{hash_fingerprint: "a", salt_fingerprint: "s1", algorithm: :argon2id},
               %{hash_fingerprint: "b", salt_fingerprint: "s2", algorithm: :argon2id}
             ])
  end

  test "duplicate salt is flagged" do
    assert {:ok, %{findings: findings}} =
             Auth.salt_audit([
               %{hash_fingerprint: "a", salt_fingerprint: "s1", algorithm: :bcrypt},
               %{hash_fingerprint: "b", salt_fingerprint: "s1", algorithm: :bcrypt}
             ])

    assert :duplicate_salt in findings
  end

  test "precomputation risk collapses with unique salt and slow derivation" do
    assert {:ok, %{risk: :high, certainty: false}} =
             Auth.precomputation_risk(%{
               salt_fingerprint: nil,
               algorithm: :sha256,
               short_or_common: true
             })

    assert {:ok, %{risk: :negligible, separate_table_per_salt_required: true}} =
             Auth.precomputation_risk(%{
               salt_fingerprint: "s1",
               unique_salt: true,
               algorithm: :argon2id
             })
  end

  test "mfa needs two distinct categories" do
    assert {:ok, %{decision: :deny, reason: :single_factor_only}} =
             Auth.mfa_decision(%{verified_categories: [:know]})

    assert {:ok, %{decision: :deny}} =
             Auth.mfa_decision(%{verified_categories: [:know, :know]})

    assert {:ok, %{decision: :allow}} =
             Auth.mfa_decision(%{verified_categories: [:know, :have]})
  end

  test "compromised password alone never allows" do
    assert {:ok, %{decision: :deny, reason: :compromised_password_without_second_factor}} =
             Auth.mfa_decision(%{verified_categories: [:know], password_compromised: true})

    assert {:ok, %{decision: :allow, compromised_password_alone_insufficient: true}} =
             Auth.mfa_decision(%{
               verified_categories: [:know, :are],
               password_compromised: true
             })
  end

  test "token profiles rank smart card highest" do
    assert {:ok, %{on_chip_processing: true, strength: 5}} = Auth.token_profile(:smart_card)

    assert {:ok, %{delivery: :registered_destination_only}} =
             Auth.token_profile(:out_of_band)

    assert {:error, :unknown_token_type} = Auth.token_profile(:paper)
  end

  test "synchronous code dies outside its window" do
    assert {:ok, %{decision: :allow, consume_code: true}} =
             Auth.otp_evaluate(%{
               mode: :synchronous,
               code_matches: true,
               code_window: 100,
               current_window: 100
             })

    assert {:ok, %{decision: :deny, reason: :outside_time_window}} =
             Auth.otp_evaluate(%{
               mode: :synchronous,
               code_matches: true,
               code_window: 100,
               current_window: 103
             })
  end

  test "consumed code cannot replay in either mode" do
    for mode <- [:synchronous, :asynchronous] do
      assert {:ok, %{decision: :deny, replay_blocked: true}} =
               Auth.otp_evaluate(%{mode: mode, code_matches: true, already_used: true})
    end
  end

  test "asynchronous code advances counter and stores hash only" do
    assert {:ok, %{decision: :allow, advance_counter_to: 8, store_hash_only: true}} =
             Auth.otp_evaluate(%{
               mode: :asynchronous,
               code_matches: true,
               code_counter: 7,
               expected_counter: 7,
               pre_generated: true
             })

    assert {:ok, %{decision: :deny, reason: :counter_already_passed}} =
             Auth.otp_evaluate(%{
               mode: :asynchronous,
               code_matches: true,
               code_counter: 6,
               expected_counter: 7
             })
  end

  test "out of band code needs registered destination" do
    assert {:ok, %{decision: :deny, reason: :unregistered_destination}} =
             Auth.otp_evaluate(%{
               mode: :asynchronous,
               code_matches: true,
               code_counter: 7,
               expected_counter: 7,
               destination_registered: false
             })
  end

  test "modality profiles separate intrusive retina from passive iris" do
    assert {:ok, %{intrusiveness: :high, health_disclosure_risk: true}} =
             Auth.modality_profile(:retina)

    assert {:ok, %{capture: :passive_remote, forgery_resistance: :high}} =
             Auth.modality_profile(:iris)

    assert {:error, :unknown_modality} = Auth.modality_profile(:dna)
  end

  test "biometric metrics compute both error rates" do
    assert {:ok, metrics} =
             Auth.biometric_metrics(%{
               false_accepts: 1,
               impostor_attempts: 1_000,
               false_rejects: 20,
               genuine_attempts: 1_000
             })

    assert metrics.false_accept_rate == 0.001
    assert metrics.false_reject_rate == 0.02
    assert metrics.security_bias == :favors_security
  end

  test "biometric metrics reject zero denominators" do
    assert {:error, :invalid_request} =
             Auth.biometric_metrics(%{
               false_accepts: 0,
               impostor_attempts: 0,
               false_rejects: 0,
               genuine_attempts: 10
             })
  end

  test "crossover picks closest rates" do
    assert {:ok, %{threshold: 0.7, exact: true, crossover_error_rate: 0.01}} =
             Auth.crossover([
               %{threshold: 0.5, false_accept_rate: 0.05, false_reject_rate: 0.001},
               %{threshold: 0.7, false_accept_rate: 0.01, false_reject_rate: 0.01},
               %{threshold: 0.9, false_accept_rate: 0.001, false_reject_rate: 0.08}
             ])

    assert {:error, :invalid_request} = Auth.crossover([])
  end

  test "sensitivity trades error rates" do
    assert {:ok, %{false_accept_rate: :decreases, false_reject_rate: :increases}} =
             Auth.sensitivity_direction(:increase)

    assert {:ok, %{favors: :convenience}} = Auth.sensitivity_direction(:decrease)
  end

  test "biometric policy allows enrolled template match with fallback" do
    assert {:ok, %{decision: :allow, template_reissuable_like_secret: false}} =
             Auth.biometric_policy(%{
               modality: :iris,
               false_accept_rate: 0.0005,
               false_reject_rate: 0.02,
               authentication_seconds: 2,
               fallback_available: true,
               template_storage: :hashed_template,
               enrolled: true,
               claimed_identity_matches: true,
               match_score: 0.95,
               match_threshold: 0.8
             })
  end

  test "biometric policy forbids raw storage and missing fallback" do
    base = %{
      modality: :fingerprint,
      false_accept_rate: 0.0005,
      false_reject_rate: 0.02,
      authentication_seconds: 2,
      fallback_available: true,
      template_storage: :hashed_template,
      enrolled: true,
      claimed_identity_matches: true
    }

    assert {:ok, %{decision: :deny, reason: :raw_biometric_storage_forbidden}} =
             Auth.biometric_policy(%{base | template_storage: :raw_sample})

    assert {:ok, %{decision: :deny, reason: :fallback_required}} =
             Auth.biometric_policy(%{base | fallback_available: false})
  end

  test "biometric policy rejects unenrolled and below threshold" do
    base = %{
      modality: :face,
      false_accept_rate: 0.0005,
      false_reject_rate: 0.02,
      authentication_seconds: 2,
      fallback_available: true,
      template_storage: :hashed_template,
      enrolled: true,
      claimed_identity_matches: true
    }

    assert {:ok, %{reason: :not_enrolled}} = Auth.biometric_policy(%{base | enrolled: false})

    assert {:ok, %{reason: :below_match_threshold}} =
             Auth.biometric_policy(Map.merge(base, %{match_score: 0.5, match_threshold: 0.8}))

    assert {:ok, %{reason: :false_accept_rate_too_high}} =
             Auth.biometric_policy(%{base | false_accept_rate: 0.01})
  end

  test "evaluate combines strength factors and lockout" do
    assert {:ok, %{decision: :allow}} =
             Auth.evaluate(%{
               secret: %{length: 28, charset_size: 27, passphrase_words: 5},
               factors: %{verified_categories: [:know, :have]},
               lockout: %{
                 failed_attempts: 0,
                 max_attempts: 5,
                 window_seconds: 600,
                 lock_seconds: 900
               }
             })

    assert {:ok, %{decision: :deny_single_factor}} =
             Auth.evaluate(%{
               secret: %{length: 28, charset_size: 27, passphrase_words: 5},
               factors: %{verified_categories: [:know]},
               lockout: %{
                 failed_attempts: 0,
                 max_attempts: 5,
                 window_seconds: 600,
                 lock_seconds: 900
               }
             })
  end
end
