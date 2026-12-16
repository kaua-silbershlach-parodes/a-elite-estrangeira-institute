defmodule AEliteEstrangeira.Illuminati.NetworkCryptographyDefense do
  @moduledoc """
  Deterministic network cryptography and attack defense decision.

  A virtual private network protects traffic crossing an
  untrusted network only when the tunnel authenticates both
  peers, negotiates fresh keys, encrypts and integrity
  protects every packet, and fails closed when negotiation
  or peer identity cannot be proven. Cleartext remote
  access, unauthenticated key exchange and legacy tunnel
  protocols deny, however convenient they remain.

  Security associations carry the negotiated parameters
  for one direction of protected traffic: algorithms,
  keys, lifetime and replay window. Related associations
  form a bundle, each direction is negotiated and expired
  on its own, rekeying happens before lifetime ends, and
  perfect forward secrecy keeps later key compromise from
  opening earlier sessions. A stale, one way or reused
  association denies.

  Cryptographic attacks target the mathematics, the
  implementation or the operator. Chosen plaintext, chosen
  ciphertext and chosen key attacks assume an attacker who
  can feed inputs and read outputs, so authenticated
  encryption, unique nonces, key separation and strict
  error handling are required. Analytic, statistical,
  differential and linear attacks grow stronger with data
  volume, so key lifetime and data limits per key bound
  what one key ever protects.

  Side channels leak secrets through observable behavior
  rather than broken mathematics: timing, response size,
  error shape, cache and power. Secret comparison runs in
  constant time, unknown and known identities cost the
  same work and return the same answer, and random delay
  never substitutes for equal work because averaging many
  samples recovers the signal.

  Hash collisions arrive far sooner than intuition says:
  finding two inputs with one hash costs about the square
  root of the hash space. Integrity and signatures need
  collision resistant hashes of adequate size, never
  truncated without recalculating the bound, while stored
  passwords need slow salted functions because their risk
  is guessing, not collision. Tokens carry enough entropy
  and uniqueness is enforced, not assumed.

  Hidden data inside a carrier file conceals existence,
  not content. Encryption protects content while traffic
  remains visible; concealment hides existence while the
  content stays exposed once found, so neither replaces
  the other. Received files are validated by content,
  re-encoded, stripped of metadata and rejected when they
  embed unexpected structures, because a file that looks
  like one thing may carry another.

  Contraband checks and video surveillance close the
  physical side. Detection notices presence, recognition
  classifies what was seen and identification names it;
  each level needs its own resolution, field of view,
  depth of field and illumination, with pan, tilt and
  infrared support where the scene demands it. Checks
  without defined response, retention and review hold,
  and surveillance without lawful purpose denies.

  Communication rests on shared numbering, protocols
  and layers. Binary, decimal, octal and hexadecimal
  notation name the same values in different bases,
  and a protocol fixes message format, order and the
  action each message triggers, so independent systems
  interoperate. Layered models divide communication
  into manageable functions that change one layer
  without rewriting the rest. Encapsulation wraps each
  layer data in its own header and trailer on sending
  and strips exactly that wrapping on receiving, in
  reverse order, so a peer layer reads only its own
  control information and payload stays intact.
  """

  @kinds [
    :ipsec_vpn,
    :security_association,
    :crypto_attack,
    :side_channel,
    :hash_collision,
    :hidden_data,
    :contraband_check,
    :video_surveillance,
    :numbering_system,
    :network_protocol,
    :layered_model,
    :encapsulation
  ]
  @numbering_base [:binary, :octal, :decimal, :hexadecimal]
  @layer_model [:osi, :tcp_ip]
  @protocol [:ikev2, :ikev1, :l2tp_ipsec, :pptp, :cleartext]
  @mode [:tunnel, :transport]
  @hash [:sha512, :sha384, :sha256, :sha1, :md5]
  @boolean_fields [
    :peer_authenticated,
    :fresh_keys,
    :encryption_enabled,
    :integrity_protected,
    :fail_closed,
    :both_directions,
    :rekey_before_expiry,
    :forward_secrecy,
    :replay_protected,
    :authenticated_encryption,
    :unique_nonce,
    :key_separation,
    :strict_errors,
    :data_limit_per_key,
    :constant_time_compare,
    :uniform_response,
    :equal_work,
    :random_delay_only,
    :truncated_hash,
    :slow_salted_password_hash,
    :token_entropy_sufficient,
    :uniqueness_enforced,
    :content_validated,
    :re_encoded,
    :metadata_stripped,
    :embedded_rejected,
    :encrypted_content,
    :response_defined,
    :retention_defined,
    :review_defined,
    :lawful_purpose,
    :detection_ready,
    :recognition_ready,
    :identification_ready,
    :illumination_adequate,
    :notation_defined,
    :range_checked,
    :message_format_defined,
    :message_order_defined,
    :actions_defined,
    :standards_based,
    :interoperability_tested,
    :layers_separated,
    :layer_change_isolated,
    :peer_layer_only,
    :header_added,
    :trailer_added,
    :decapsulation_reverse_order,
    :payload_intact
  ]
  @max_records 64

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

  @spec surveillance_levels() :: [atom()]
  def surveillance_levels, do: [:detection, :recognition, :identification]

  @spec numbering_bases() :: [atom()]
  def numbering_bases, do: @numbering_base

  @spec layer_models() :: [atom()]
  def layer_models, do: @layer_model

  defp valid_record?(%{} = record) do
    Map.get(record, :kind) in @kinds and
      Map.get(record, :protocol, :ikev2) in @protocol and
      Map.get(record, :mode, :tunnel) in @mode and
      Map.get(record, :hash, :sha256) in @hash and
      Map.get(record, :numbering_base, :binary) in @numbering_base and
      Map.get(record, :layer_model, :tcp_ip) in @layer_model and
      Enum.all?(@boolean_fields, fn field -> is_boolean(Map.get(record, field, false)) end)
  end

  defp valid_record?(_record), do: false
  defp flag(record, field), do: Map.get(record, field, false)

  defp evaluate_record(record) do
    reasons =
      []
      |> vpn_reasons(record)
      |> association_reasons(record)
      |> attack_reasons(record)
      |> side_channel_reasons(record)
      |> collision_reasons(record)
      |> hidden_data_reasons(record)
      |> contraband_reasons(record)
      |> surveillance_reasons(record)
      |> numbering_reasons(record)
      |> protocol_reasons(record)
      |> layered_reasons(record)
      |> encapsulation_reasons(record)

    %{
      kind: record.kind,
      status: status(record),
      decision: decide(reasons),
      reasons: reasons,
      score: max(0, 100 - 10 * length(reasons))
    }
  end

  defp status(%{kind: :ipsec_vpn, protocol: :ikev2}), do: :preferred

  defp status(%{kind: :hash_collision, hash: hash}) when hash in [:sha512, :sha384],
    do: :preferred

  defp status(%{kind: :ipsec_vpn, protocol: protocol})
       when protocol in [:pptp, :cleartext],
       do: :legacy

  defp status(%{kind: :hash_collision, hash: hash}) when hash in [:sha1, :md5], do: :legacy
  defp status(_record), do: :standard

  defp vpn_reasons(reasons, %{kind: :ipsec_vpn} = record) do
    protocol = Map.get(record, :protocol, :ikev2)

    reasons
    |> add_if(protocol in [:pptp, :cleartext], :legacy_tunnel_protocol)
    |> add_unless(flag(record, :peer_authenticated), :peer_unauthenticated)
    |> add_unless(flag(record, :fresh_keys), :keys_not_fresh)
    |> add_unless(flag(record, :encryption_enabled), :traffic_unencrypted)
    |> add_unless(flag(record, :integrity_protected), :integrity_unprotected)
    |> add_unless(flag(record, :fail_closed), :tunnel_fails_open)
  end

  defp vpn_reasons(reasons, _record), do: reasons

  defp association_reasons(reasons, %{kind: :security_association} = record) do
    reasons
    |> add_unless(flag(record, :both_directions), :association_one_way)
    |> add_unless(flag(record, :rekey_before_expiry), :rekey_after_expiry)
    |> add_unless(flag(record, :forward_secrecy), :forward_secrecy_absent)
    |> add_unless(flag(record, :replay_protected), :replay_unprotected)
    |> add_unless(flag(record, :fresh_keys), :association_reused)
  end

  defp association_reasons(reasons, _record), do: reasons

  defp attack_reasons(reasons, %{kind: :crypto_attack} = record) do
    reasons
    |> add_unless(flag(record, :authenticated_encryption), :encryption_unauthenticated)
    |> add_unless(flag(record, :unique_nonce), :nonce_reused)
    |> add_unless(flag(record, :key_separation), :keys_unseparated)
    |> add_unless(flag(record, :strict_errors), :error_oracle)
    |> add_unless(flag(record, :data_limit_per_key), :key_data_unbounded)
  end

  defp attack_reasons(reasons, _record), do: reasons

  defp side_channel_reasons(reasons, %{kind: :side_channel} = record) do
    reasons
    |> add_unless(flag(record, :constant_time_compare), :secret_compare_variable_time)
    |> add_unless(flag(record, :uniform_response), :response_distinguishes_identity)
    |> add_unless(flag(record, :equal_work), :work_distinguishes_identity)
    |> add_if(flag(record, :random_delay_only), :delay_masks_timing)
  end

  defp side_channel_reasons(reasons, _record), do: reasons

  defp collision_reasons(reasons, %{kind: :hash_collision} = record) do
    hash = Map.get(record, :hash, :sha256)

    reasons
    |> add_if(hash in [:sha1, :md5], :hash_collision_weak)
    |> add_if(flag(record, :truncated_hash), :hash_truncated)
    |> add_unless(flag(record, :slow_salted_password_hash), :password_hash_fast)
    |> add_unless(flag(record, :token_entropy_sufficient), :token_entropy_low)
    |> add_unless(flag(record, :uniqueness_enforced), :uniqueness_assumed)
  end

  defp collision_reasons(reasons, _record), do: reasons

  defp hidden_data_reasons(reasons, %{kind: :hidden_data} = record) do
    reasons
    |> add_unless(flag(record, :content_validated), :carrier_unvalidated)
    |> add_unless(flag(record, :re_encoded), :carrier_not_re_encoded)
    |> add_unless(flag(record, :metadata_stripped), :metadata_retained)
    |> add_unless(flag(record, :embedded_rejected), :embedded_structure_accepted)
    |> add_unless(flag(record, :encrypted_content), :concealment_without_encryption)
  end

  defp hidden_data_reasons(reasons, _record), do: reasons

  defp contraband_reasons(reasons, %{kind: :contraband_check} = record) do
    reasons
    |> add_unless(flag(record, :response_defined), :check_response_undefined)
    |> add_unless(flag(record, :retention_defined), :check_retention_undefined)
    |> add_unless(flag(record, :review_defined), :check_review_undefined)
    |> add_unless(flag(record, :lawful_purpose), :check_purpose_unlawful)
  end

  defp contraband_reasons(reasons, _record), do: reasons

  defp surveillance_reasons(reasons, %{kind: :video_surveillance} = record) do
    reasons
    |> add_unless(flag(record, :lawful_purpose), :surveillance_purpose_unlawful)
    |> add_unless(flag(record, :detection_ready), :detection_not_ready)
    |> add_unless(flag(record, :recognition_ready), :recognition_not_ready)
    |> add_unless(flag(record, :identification_ready), :identification_not_ready)
    |> add_unless(flag(record, :illumination_adequate), :illumination_inadequate)
    |> add_unless(flag(record, :retention_defined), :surveillance_retention_undefined)
  end

  defp surveillance_reasons(reasons, _record), do: reasons

  defp numbering_reasons(reasons, %{kind: :numbering_system} = record) do
    reasons
    |> add_unless(flag(record, :notation_defined), :numbering_notation_undefined)
    |> add_unless(flag(record, :range_checked), :numbering_range_unchecked)
  end

  defp numbering_reasons(reasons, _record), do: reasons

  defp protocol_reasons(reasons, %{kind: :network_protocol} = record) do
    reasons
    |> add_unless(flag(record, :message_format_defined), :protocol_format_undefined)
    |> add_unless(flag(record, :message_order_defined), :protocol_order_undefined)
    |> add_unless(flag(record, :actions_defined), :protocol_actions_undefined)
    |> add_unless(flag(record, :standards_based), :protocol_not_standards_based)
    |> add_unless(flag(record, :interoperability_tested), :interoperability_untested)
  end

  defp protocol_reasons(reasons, _record), do: reasons

  defp layered_reasons(reasons, %{kind: :layered_model} = record) do
    reasons
    |> add_unless(flag(record, :layers_separated), :layers_not_separated)
    |> add_unless(flag(record, :layer_change_isolated), :layer_change_not_isolated)
    |> add_unless(flag(record, :peer_layer_only), :peer_layer_boundary_broken)
  end

  defp layered_reasons(reasons, _record), do: reasons

  defp encapsulation_reasons(reasons, %{kind: :encapsulation} = record) do
    reasons
    |> add_unless(flag(record, :header_added), :encapsulation_header_absent)
    |> add_unless(flag(record, :decapsulation_reverse_order), :decapsulation_order_wrong)
    |> add_unless(flag(record, :payload_intact), :payload_not_intact)
    |> add_unless(flag(record, :peer_layer_only), :encapsulation_peer_boundary_broken)
  end

  defp encapsulation_reasons(reasons, _record), do: reasons

  @deny_reasons [
    :legacy_tunnel_protocol,
    :peer_unauthenticated,
    :traffic_unencrypted,
    :integrity_unprotected,
    :tunnel_fails_open,
    :association_one_way,
    :replay_unprotected,
    :encryption_unauthenticated,
    :nonce_reused,
    :error_oracle,
    :secret_compare_variable_time,
    :response_distinguishes_identity,
    :work_distinguishes_identity,
    :hash_collision_weak,
    :password_hash_fast,
    :token_entropy_low,
    :carrier_unvalidated,
    :embedded_structure_accepted,
    :concealment_without_encryption,
    :check_purpose_unlawful,
    :surveillance_purpose_unlawful,
    :protocol_format_undefined,
    :protocol_order_undefined,
    :payload_not_intact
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
