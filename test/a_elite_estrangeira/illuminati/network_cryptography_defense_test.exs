defmodule AEliteEstrangeira.Illuminati.NetworkCryptographyDefenseTest do
  use ExUnit.Case, async: true

  alias AEliteEstrangeira.Illuminati.NetworkCryptographyDefense

  defp evaluate(records), do: NetworkCryptographyDefense.evaluate(%{records: records})

  test "authenticated encrypted tunnel allows and is preferred" do
    assert {:ok, %{records: [%{decision: :allow, status: :preferred}]}} =
             evaluate([
               %{
                 kind: :ipsec_vpn,
                 protocol: :ikev2,
                 mode: :tunnel,
                 peer_authenticated: true,
                 fresh_keys: true,
                 encryption_enabled: true,
                 integrity_protected: true,
                 fail_closed: true
               }
             ])
  end

  test "legacy or cleartext tunnel denies" do
    assert {:ok, %{records: [%{decision: :deny, status: :legacy, reasons: reasons}]}} =
             evaluate([%{kind: :ipsec_vpn, protocol: :cleartext}])

    assert :legacy_tunnel_protocol in reasons
    assert :peer_unauthenticated in reasons
  end

  test "complete association bundle allows" do
    assert {:ok, %{records: [%{decision: :allow}]}} =
             evaluate([
               %{
                 kind: :security_association,
                 both_directions: true,
                 rekey_before_expiry: true,
                 forward_secrecy: true,
                 replay_protected: true,
                 fresh_keys: true
               }
             ])
  end

  test "one way association without replay protection denies" do
    assert {:ok, %{records: [%{decision: :deny, reasons: reasons}]}} =
             evaluate([%{kind: :security_association, fresh_keys: true}])

    assert :association_one_way in reasons
    assert :replay_unprotected in reasons
  end

  test "missing forward secrecy holds" do
    assert {:ok, %{records: [%{decision: :hold}]}} =
             evaluate([
               %{
                 kind: :security_association,
                 both_directions: true,
                 rekey_before_expiry: true,
                 replay_protected: true,
                 fresh_keys: true
               }
             ])
  end

  test "authenticated encryption with separated bounded keys allows" do
    assert {:ok, %{records: [%{decision: :allow}]}} =
             evaluate([
               %{
                 kind: :crypto_attack,
                 authenticated_encryption: true,
                 unique_nonce: true,
                 key_separation: true,
                 strict_errors: true,
                 data_limit_per_key: true
               }
             ])
  end

  test "nonce reuse and error oracle deny" do
    assert {:ok, %{records: [%{decision: :deny, reasons: reasons}]}} =
             evaluate([%{kind: :crypto_attack, authenticated_encryption: true}])

    assert :nonce_reused in reasons
    assert :error_oracle in reasons
  end

  test "constant time uniform equal work allows" do
    assert {:ok, %{records: [%{decision: :allow}]}} =
             evaluate([
               %{
                 kind: :side_channel,
                 constant_time_compare: true,
                 uniform_response: true,
                 equal_work: true
               }
             ])
  end

  test "random delay alone does not fix timing leak" do
    assert {:ok, %{records: [%{decision: :deny, reasons: reasons}]}} =
             evaluate([%{kind: :side_channel, random_delay_only: true}])

    assert :secret_compare_variable_time in reasons
    assert :delay_masks_timing in reasons
  end

  test "strong hash with slow password function allows" do
    assert {:ok, %{records: [%{decision: :allow, status: :preferred}]}} =
             evaluate([
               %{
                 kind: :hash_collision,
                 hash: :sha384,
                 slow_salted_password_hash: true,
                 token_entropy_sufficient: true,
                 uniqueness_enforced: true
               }
             ])
  end

  test "weak hash and fast password hash deny" do
    assert {:ok, %{records: [%{decision: :deny, status: :legacy, reasons: reasons}]}} =
             evaluate([%{kind: :hash_collision, hash: :md5}])

    assert :hash_collision_weak in reasons
    assert :password_hash_fast in reasons
  end

  test "truncated hash holds when the rest is sound" do
    assert {:ok, %{records: [%{decision: :hold, reasons: [:hash_truncated]}]}} =
             evaluate([
               %{
                 kind: :hash_collision,
                 hash: :sha256,
                 truncated_hash: true,
                 slow_salted_password_hash: true,
                 token_entropy_sufficient: true,
                 uniqueness_enforced: true
               }
             ])
  end

  test "validated re-encoded carrier allows" do
    assert {:ok, %{records: [%{decision: :allow}]}} =
             evaluate([
               %{
                 kind: :hidden_data,
                 content_validated: true,
                 re_encoded: true,
                 metadata_stripped: true,
                 embedded_rejected: true,
                 encrypted_content: true
               }
             ])
  end

  test "concealment without encryption denies" do
    assert {:ok, %{records: [%{decision: :deny, reasons: reasons}]}} =
             evaluate([%{kind: :hidden_data, content_validated: true, embedded_rejected: true}])

    assert :concealment_without_encryption in reasons
  end

  test "defined contraband check allows" do
    assert {:ok, %{records: [%{decision: :allow}]}} =
             evaluate([
               %{
                 kind: :contraband_check,
                 response_defined: true,
                 retention_defined: true,
                 review_defined: true,
                 lawful_purpose: true
               }
             ])
  end

  test "surveillance levels are ordered and complete surveillance allows" do
    assert NetworkCryptographyDefense.surveillance_levels() ==
             [:detection, :recognition, :identification]

    assert {:ok, %{records: [%{decision: :allow}]}} =
             evaluate([
               %{
                 kind: :video_surveillance,
                 lawful_purpose: true,
                 detection_ready: true,
                 recognition_ready: true,
                 identification_ready: true,
                 illumination_adequate: true,
                 retention_defined: true
               }
             ])
  end

  test "surveillance without lawful purpose denies" do
    assert {:ok, %{records: [%{decision: :deny}]}} =
             evaluate([%{kind: :video_surveillance, detection_ready: true}])
  end

  test "summary counts decisions" do
    assert {:ok, %{summary: %{total: 2, allowed: 1, denied: 1}}} =
             evaluate([
               %{
                 kind: :side_channel,
                 constant_time_compare: true,
                 uniform_response: true,
                 equal_work: true
               },
               %{kind: :ipsec_vpn, protocol: :pptp}
             ])
  end

  test "invalid requests are rejected" do
    assert {:error, :invalid_request} = NetworkCryptographyDefense.evaluate(%{records: []})
    assert {:error, :invalid_request} = evaluate([%{kind: :unknown}])
    assert {:error, :invalid_request} = evaluate([%{kind: :ipsec_vpn, protocol: :unknown}])
    assert {:error, :invalid_request} = NetworkCryptographyDefense.evaluate(nil)
  end

  test "defined numbering and protocol allow" do
    assert {:ok, %{summary: %{allowed: 2}}} =
             evaluate([
               %{
                 kind: :numbering_system,
                 numbering_base: :hexadecimal,
                 notation_defined: true,
                 range_checked: true
               },
               %{
                 kind: :network_protocol,
                 message_format_defined: true,
                 message_order_defined: true,
                 actions_defined: true,
                 standards_based: true,
                 interoperability_tested: true
               }
             ])
  end

  test "undefined protocol format denies" do
    assert {:ok, %{records: [%{decision: :deny, reasons: reasons}]}} =
             evaluate([%{kind: :network_protocol}])

    assert :protocol_format_undefined in reasons
  end

  test "separated layered model allows" do
    assert {:ok, %{records: [%{decision: :allow}]}} =
             evaluate([
               %{
                 kind: :layered_model,
                 layer_model: :tcp_ip,
                 layers_separated: true,
                 layer_change_isolated: true,
                 peer_layer_only: true
               }
             ])
  end

  test "ordered encapsulation allows and broken payload denies" do
    assert {:ok, %{records: [%{decision: :allow}]}} =
             evaluate([
               %{
                 kind: :encapsulation,
                 header_added: true,
                 trailer_added: true,
                 decapsulation_reverse_order: true,
                 payload_intact: true,
                 peer_layer_only: true
               }
             ])

    assert {:ok, %{records: [%{decision: :deny}]}} =
             evaluate([%{kind: :encapsulation, header_added: true}])
  end

  test "network foundation catalogues and invalid values" do
    assert NetworkCryptographyDefense.numbering_bases() == [
             :binary,
             :octal,
             :decimal,
             :hexadecimal
           ]

    assert :osi in NetworkCryptographyDefense.layer_models()

    assert {:error, :invalid_request} =
             evaluate([%{kind: :numbering_system, numbering_base: :unknown}])
  end

  test "reference and internet layer catalogues map both ways" do
    assert NetworkCryptographyDefense.osi_layers() == [
             :physical,
             :data_link,
             :network,
             :transport,
             :session,
             :presentation,
             :application
           ]

    assert NetworkCryptographyDefense.tcp_ip_layers() == [
             :network_access,
             :internet,
             :host_to_host_transport,
             :application
           ]

    assert NetworkCryptographyDefense.osi_to_tcp_ip(:data_link) == :network_access
    assert NetworkCryptographyDefense.osi_to_tcp_ip(:network) == :internet
    assert NetworkCryptographyDefense.osi_to_tcp_ip(:presentation) == :application
    assert NetworkCryptographyDefense.osi_to_tcp_ip(:unknown) == nil
    assert NetworkCryptographyDefense.tcp_ip_to_osi(:network_access) == [:physical, :data_link]

    assert NetworkCryptographyDefense.tcp_ip_to_osi(:application) == [
             :session,
             :presentation,
             :application
           ]

    assert NetworkCryptographyDefense.ipv4_classes() == [
             :class_a,
             :class_b,
             :class_c,
             :class_d,
             :class_e
           ]

    assert NetworkCryptographyDefense.broadcast_types() == [:directed, :limited]
    assert NetworkCryptographyDefense.nat_types() == [:one_to_one, :pool, :many_to_one]
    assert NetworkCryptographyDefense.dns_query_types() == [:forward, :reverse]
  end

  test "complete layer packet addressing translation and resolution allow" do
    assert {:ok, %{summary: %{allowed: 9}}} =
             evaluate([
               %{
                 kind: :osi_layer,
                 osi_layer: :transport,
                 layer_function_defined: true,
                 adjacent_interfaces_defined: true,
                 peer_communication_defined: true,
                 layer_security_defined: true
               },
               %{
                 kind: :tcp_ip_layer,
                 tcp_ip_layer: :internet,
                 client_server_defined: true,
                 ports_defined: true,
                 transport_service_defined: true,
                 routing_defined: true,
                 address_mapping_defined: true,
                 frame_format_defined: true,
                 medium_interface_defined: true
               },
               %{
                 kind: :ip_packet,
                 header_positional: true,
                 header_length_checked: true,
                 source_address_present: true,
                 destination_address_present: true,
                 best_effort_acknowledged: true,
                 reliability_delegated: true
               },
               %{
                 kind: :ipv4_address,
                 ipv4_class: :class_c,
                 cidr_notation_used: true,
                 network_host_split_defined: true,
                 subnet_sized: true,
                 address_unique: true,
                 reserved_class_respected: true
               },
               %{
                 kind: :broadcast_address,
                 broadcast_type: :limited,
                 broadcast_scoped: true,
                 router_forwarding_blocked: true,
                 host_bits_checked: true,
                 broadcast_rate_limited: true
               },
               %{
                 kind: :private_addressing,
                 private_range_used: true,
                 internal_structure_hidden: true,
                 egress_translation_defined: true,
                 private_not_routed_publicly: true
               },
               %{
                 kind: :network_address_translation,
                 nat_type: :many_to_one,
                 mapping_defined: true,
                 pool_sized: true,
                 port_mapping_unique: true,
                 inbound_rules_defined: true,
                 internal_structure_hidden: true
               },
               %{
                 kind: :name_resolution,
                 resolution_method: :dns,
                 dns_query: :forward,
                 hierarchy_defined: true,
                 forward_lookup_defined: true,
                 reverse_lookup_defined: true,
                 resolver_configured: true,
                 host_table_maintained: true,
                 distributed_resolution: true
               },
               %{
                 kind: :dns_security,
                 response_authenticated: true,
                 transaction_id_randomized: true,
                 source_port_randomized: true,
                 cache_validation_defined: true,
                 registrar_protected: true,
                 spoofing_monitored: true,
                 hijack_monitored: true,
                 authenticated_records_validated: true,
                 resolver_allowlisted: true
               }
             ])
  end

  test "unauthenticated name answers and public private routing deny" do
    assert {:ok, %{records: [%{decision: :deny, reasons: dns_reasons}]}} =
             evaluate([%{kind: :dns_security}])

    assert :dns_response_unauthenticated in dns_reasons
    assert :dns_cache_unvalidated in dns_reasons

    assert {:ok, %{records: [%{decision: :deny}]}} =
             evaluate([%{kind: :private_addressing, private_range_used: true}])

    assert {:ok, %{records: [%{decision: :deny}]}} =
             evaluate([%{kind: :broadcast_address, broadcast_type: :directed}])

    assert {:ok, %{records: [%{decision: :deny}]}} =
             evaluate([%{kind: :ip_packet, header_positional: true}])
  end

  test "reserved address class and invalid layer values" do
    assert {:ok, %{records: [%{status: :reserved}]}} =
             evaluate([
               %{
                 kind: :ipv4_address,
                 ipv4_class: :class_e,
                 cidr_notation_used: true,
                 network_host_split_defined: true,
                 subnet_sized: true,
                 address_unique: true,
                 reserved_class_respected: true
               }
             ])

    assert {:error, :invalid_request} =
             evaluate([%{kind: :osi_layer, osi_layer: :unknown}])

    assert {:error, :invalid_request} =
             evaluate([%{kind: :network_address_translation, nat_type: :unknown}])
  end
end
