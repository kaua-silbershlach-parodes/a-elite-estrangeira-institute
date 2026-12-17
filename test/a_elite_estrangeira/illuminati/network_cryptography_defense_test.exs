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

  test "transport catalogues ports headers and scan states" do
    assert NetworkCryptographyDefense.ipv6_prefixes() == [
             :link_local,
             :multicast,
             :global_unicast,
             :ipv6_to_ipv4_gateway
           ]

    assert NetworkCryptographyDefense.ipv6_transition_methods() == [:tunnel, :translation]
    assert :esp in NetworkCryptographyDefense.next_headers()
    assert NetworkCryptographyDefense.transport_protocols() == [:tcp, :udp, :icmp]
    assert NetworkCryptographyDefense.port_classes() == [:well_known, :ephemeral]

    assert NetworkCryptographyDefense.tcp_flags() == [
             :urg,
             :ack,
             :psh,
             :rst,
             :syn,
             :fin,
             :ece,
             :cwr,
             :ns
           ]

    assert NetworkCryptographyDefense.scan_responses() == [:syn_ack, :rst_ack, :no_response]
    assert :time_exceeded in NetworkCryptographyDefense.icmp_messages()
    assert :hop_limit in NetworkCryptographyDefense.ipv6_header_fields()

    assert NetworkCryptographyDefense.udp_header_fields() == [
             :source_port,
             :destination_port,
             :length,
             :checksum
           ]

    assert :sequence_number in NetworkCryptographyDefense.tcp_header_fields()

    assert NetworkCryptographyDefense.udp_service_ports() == %{
             dns: 53,
             ntp: 123,
             bootp: [67, 68],
             tftp: 69,
             snmp: 161
           }

    assert NetworkCryptographyDefense.tcp_service_ports().https == 443
    assert NetworkCryptographyDefense.port_class(443) == :well_known
    assert NetworkCryptographyDefense.port_class(49_152) == :ephemeral
    assert NetworkCryptographyDefense.port_class(0) == nil
    assert NetworkCryptographyDefense.port_class(65_536) == nil
    assert NetworkCryptographyDefense.scan_port_state(:syn_ack) == :open
    assert NetworkCryptographyDefense.scan_port_state(:rst_ack) == :closed
    assert NetworkCryptographyDefense.scan_port_state(:no_response) == :filtered_or_unknown
  end

  test "complete authenticated addressing transport and diagnostic records allow" do
    assert {:ok, %{summary: %{allowed: 14, preferred: 1}}} =
             evaluate([
               %{
                 kind: :dnssec_validation,
                 origin_authority_validated: true,
                 data_integrity_validated: true,
                 chain_of_trust_validated: true,
                 authenticated_denial_validated: true,
                 confidentiality_not_assumed: true,
                 unvalidated_fallback_blocked: true
               },
               %{
                 kind: :ipv6_address,
                 ipv6_prefix: :global_unicast,
                 prefix_delegation_defined: true,
                 route_aggregation_defined: true,
                 autoconfiguration_defined: true,
                 interface_id_unique: true,
                 hardware_identity_hidden: true,
                 compression_canonical: true,
                 subnet_sized: true,
                 address_unique: true
               },
               %{
                 kind: :ipv6_header,
                 next_header: :tcp,
                 header_fixed_length_checked: true,
                 traffic_class_defined: true,
                 flow_label_defined: true,
                 payload_length_checked: true,
                 next_header_chain_validated: true,
                 hop_limit_enforced: true,
                 source_address_present: true,
                 destination_address_present: true
               },
               %{
                 kind: :ipv6_transition,
                 ipv6_transition: :tunnel,
                 tunnel_endpoint_authenticated: true,
                 translation_gateway_defined: true,
                 transition_monitored: true,
                 next_header_chain_validated: true
               },
               %{
                 kind: :udp_datagram,
                 transport_protocol: :udp,
                 port_class: :well_known,
                 connectionless_acknowledged: true,
                 loss_tolerated: true,
                 reordering_tolerated: true,
                 application_retry_defined: true,
                 source_port_present: true,
                 destination_port_present: true,
                 datagram_length_checked: true,
                 checksum_validated: true,
                 service_port_expected: true,
                 sender_not_trusted_by_port: true
               },
               %{
                 kind: :tcp_connection,
                 transport_protocol: :tcp,
                 handshake_completed: true,
                 session_established: true,
                 reliable_delivery_defined: true,
                 failure_notified: true
               },
               %{
                 kind: :tcp_header,
                 port_class: :ephemeral,
                 source_port_present: true,
                 destination_port_present: true,
                 sequence_numbers_tracked: true,
                 acknowledgement_numbers_tracked: true,
                 header_length_checked: true,
                 header_options_checked: true,
                 service_port_expected: true
               },
               %{
                 kind: :tcp_flags,
                 tcp_flag: :ack,
                 flag_combination_valid: true,
                 urgent_flag_justified: true,
                 reset_handling_defined: true,
                 graceful_finish_defined: true,
                 congestion_response_defined: true
               },
               %{
                 kind: :port_scan,
                 scan_response: :no_response,
                 scan_authorized: true,
                 scan_scope_defined: true,
                 silence_treated_unknown: true
               },
               %{
                 kind: :socket_pair,
                 source_address_present: true,
                 source_port_present: true,
                 destination_address_present: true,
                 destination_port_present: true,
                 connection_uniquely_identified: true
               },
               %{
                 kind: :icmp_message,
                 icmp_purpose: :error_report,
                 icmp_message: :time_exceeded,
                 type_code_defined: true,
                 error_reporting_defined: true,
                 essential_types_allowed: true,
                 dangerous_types_filtered: true
               },
               %{
                 kind: :ping_probe,
                 icmp_message: :echo_reply,
                 echo_reply_received: true,
                 blocked_traffic_considered: true,
                 absence_treated_inconclusive: true,
                 tcp_fallback_defined: true
               },
               %{
                 kind: :traceroute_path,
                 ttl_incremented: true,
                 silent_hop_tolerated: true,
                 multiple_probes_per_hop: true,
                 shared_egress_compared: true,
                 path_mapping_authorized: true
               },
               %{
                 kind: :transport_protocol,
                 transport_protocol: :icmp,
                 reliability_fit_defined: true,
                 query_type_fit_defined: true,
                 diagnostic_fit_defined: true,
                 protocol_id_reviewed: true,
                 capture_residue_examined: true
               }
             ])
  end

  test "unvalidated records anomalous flags and misread silence deny" do
    assert {:ok, %{records: [%{decision: :deny, reasons: dnssec_reasons}]}} =
             evaluate([%{kind: :dnssec_validation}])

    assert :dnssec_origin_unvalidated in dnssec_reasons
    assert :dnssec_fallback_unvalidated in dnssec_reasons

    assert {:ok, %{records: [%{decision: :deny, status: :filtered_or_unknown}]}} =
             evaluate([%{kind: :port_scan, scan_response: :no_response}])

    assert {:ok, %{records: [%{decision: :deny, status: :inconclusive}]}} =
             evaluate([%{kind: :ping_probe}])

    assert {:ok, %{records: [%{decision: :deny}]}} =
             evaluate([%{kind: :tcp_flags, tcp_flag: :syn}])

    assert {:ok, %{records: [%{decision: :deny}]}} =
             evaluate([%{kind: :udp_datagram, transport_protocol: :udp}])

    assert {:ok, %{records: [%{decision: :deny, status: :reserved}]}} =
             evaluate([%{kind: :ipv6_address, ipv6_prefix: :multicast}])
  end

  test "invalid transport catalogue values are rejected" do
    assert {:error, :invalid_request} = evaluate([%{kind: :ipv6_address, ipv6_prefix: :unknown}])
    assert {:error, :invalid_request} = evaluate([%{kind: :ipv6_header, next_header: :unknown}])
    assert {:error, :invalid_request} = evaluate([%{kind: :tcp_flags, tcp_flag: :unknown}])
    assert {:error, :invalid_request} = evaluate([%{kind: :port_scan, scan_response: :unknown}])
    assert {:error, :invalid_request} = evaluate([%{kind: :icmp_message, icmp_message: :unknown}])
  end

  test "application storage and voice catalogues are complete" do
    assert NetworkCryptographyDefense.remote_access_versions() == [:ssh_v2, :ssh_v1]
    assert :tftp in NetworkCryptographyDefense.cleartext_services()
    assert NetworkCryptographyDefense.file_transfer_modes() == [:passive, :active]
    assert NetworkCryptographyDefense.management_versions() == [:snmp_v3, :snmp_v2c, :snmp_v1]
    assert NetworkCryptographyDefense.management_modes() == [:polling, :trap]
    assert NetworkCryptographyDefense.industrial_auth_modes() == [:pki, :preshared_key]
    assert NetworkCryptographyDefense.storage_access_levels() == [:file_level, :block_level]
    assert :tcp_ip in NetworkCryptographyDefense.storage_transports()
    assert NetworkCryptographyDefense.storage_service_ports().block_storage == 3260
    assert NetworkCryptographyDefense.udp_service_ports().tftp == 69
    assert :softphone in NetworkCryptographyDefense.voice_endpoints()
    assert :software_exchange in NetworkCryptographyDefense.voice_architecture_types()
    assert :registrar_server in NetworkCryptographyDefense.voice_components()
  end

  test "complete application industrial storage and voice records allow" do
    assert {:ok, %{summary: %{allowed: 12, preferred: 3}}} =
             evaluate([
               %{
                 kind: :secure_remote_access,
                 remote_access_version: :ssh_v2,
                 peer_authenticated: true,
                 key_authentication_defined: true,
                 host_identity_verified: true,
                 encryption_enabled: true,
                 integrity_protected: true,
                 cipher_choice_reviewed: true,
                 compression_reviewed: true
               },
               %{
                 kind: :secure_email,
                 message_signed: true,
                 message_encrypted: true,
                 endpoint_support_defined: true,
                 server_transit_preserved: true,
                 sender_certificate_validated: true
               },
               %{
                 kind: :secure_application,
                 application_support_coded: true,
                 pki_enrollment_defined: true,
                 backward_compatibility_reviewed: true,
                 protection_above_transport_defined: true,
                 encryption_enabled: true,
                 integrity_protected: true
               },
               %{
                 kind: :cleartext_protocol,
                 cleartext_service: :ftp,
                 file_transfer_mode: :passive,
                 data_channel_direction_defined: true,
                 firewall_path_reviewed: true,
                 replacement_defined: true,
                 network_segmented: true
               },
               %{
                 kind: :network_management,
                 management_version: :snmp_v3,
                 management_mode: :trap,
                 polling_defined: true,
                 trap_defined: true,
                 read_community_scoped: true,
                 write_community_scoped: true,
                 management_auth_defined: true,
                 encryption_enabled: true,
                 integrity_protected: true
               },
               %{
                 kind: :multilayer_protocol,
                 layers_spanned_defined: true,
                 single_layer_not_forced: true,
                 cross_layer_controls_defined: true
               },
               %{
                 kind: :industrial_protocol,
                 industrial_auth: :pki,
                 vendor_interoperability_defined: true,
                 control_commands_authenticated: true,
                 key_mode_reviewed: true,
                 network_segmented: true,
                 peer_authenticated: true,
                 encryption_enabled: true,
                 integrity_protected: true
               },
               %{
                 kind: :network_storage,
                 storage_access: :block_level,
                 storage_transport: :tcp_ip,
                 access_level_defined: true,
                 fabric_segmented: true,
                 redundancy_defined: true,
                 logical_unit_access_controlled: true,
                 routability_reviewed: true,
                 storage_port_expected: true
               },
               %{
                 kind: :voice_over_ip,
                 voice_endpoint: :ip_phone,
                 endpoint_inventoried: true,
                 convergence_reviewed: true,
                 private_link_defined: true,
                 fallback_line_defined: true,
                 quality_monitored: true,
                 codec_reviewed: true
               },
               %{
                 kind: :telephony_exchange,
                 remote_maintenance_protected: true,
                 toll_abuse_monitored: true,
                 voicemail_access_protected: true,
                 internal_pivot_blocked: true
               },
               %{
                 kind: :multifunction_device,
                 endpoint_inventoried: true,
                 function_separation_defined: true,
                 document_retrieval_enforced: true,
                 network_bridge_blocked: true
               },
               %{
                 kind: :voice_architecture,
                 voice_architecture_type: :hybrid_phased,
                 voice_component: :media_gateway,
                 deployment_model_defined: true,
                 component_roles_defined: true,
                 consolidation_risk_reviewed: true,
                 signaling_path_monitored: true,
                 media_path_monitored: true,
                 provider_interconnect_reviewed: true,
                 endpoint_identity_verified: true
               }
             ])
  end

  test "legacy cleartext default and pivot records deny" do
    assert {:ok, %{records: [%{decision: :deny, status: :legacy, reasons: ssh_reasons}]}} =
             evaluate([%{kind: :secure_remote_access, remote_access_version: :ssh_v1}])

    assert :remote_access_version_legacy in ssh_reasons

    assert {:ok, %{records: [%{decision: :deny, status: :legacy, reasons: tftp_reasons}]}} =
             evaluate([
               %{
                 kind: :cleartext_protocol,
                 cleartext_service: :tftp,
                 cleartext_credentials_exposed: true
               }
             ])

    assert :unauthenticated_file_transfer in tftp_reasons
    assert :cleartext_credentials_exposed in tftp_reasons

    assert {:ok, %{records: [%{decision: :deny, status: :legacy, reasons: snmp_reasons}]}} =
             evaluate([
               %{
                 kind: :network_management,
                 management_version: :snmp_v2c,
                 default_community_present: true
               }
             ])

    assert :default_management_community in snmp_reasons
    assert :management_write_unscoped in snmp_reasons

    assert {:ok, %{records: [%{decision: :deny, status: :legacy}]}} =
             evaluate([%{kind: :industrial_protocol, industrial_auth: :preshared_key}])

    assert {:ok, %{records: [%{decision: :deny, reasons: storage_reasons}]}} =
             evaluate([%{kind: :network_storage, storage_access: :block_level}])

    assert :storage_fabric_unsegmented in storage_reasons
    assert :logical_unit_uncontrolled in storage_reasons

    assert {:ok, %{records: [%{decision: :deny, reasons: exchange_reasons}]}} =
             evaluate([%{kind: :telephony_exchange, default_password_present: true}])

    assert :exchange_default_password in exchange_reasons
    assert :exchange_internal_pivot_open in exchange_reasons

    assert {:ok, %{records: [%{decision: :deny, reasons: device_reasons}]}} =
             evaluate([%{kind: :multifunction_device, abandoned_document_exposed: true}])

    assert :abandoned_document_exposed in device_reasons
    assert :multifunction_bridge_open in device_reasons
  end

  test "active channel and unmonitored voice paths hold" do
    assert {:ok, %{records: [%{decision: :hold, reasons: ftp_reasons}]}} =
             evaluate([
               %{
                 kind: :cleartext_protocol,
                 cleartext_service: :ftp,
                 file_transfer_mode: :active,
                 data_channel_direction_defined: true,
                 firewall_path_reviewed: true,
                 replacement_defined: true,
                 network_segmented: true
               }
             ])

    assert :active_data_channel_reversed in ftp_reasons

    assert {:ok, %{records: [%{decision: :hold, reasons: voice_reasons}]}} =
             evaluate([%{kind: :voice_architecture, deployment_model_defined: true}])

    assert :voice_signaling_unmonitored in voice_reasons
    assert :voice_media_unmonitored in voice_reasons
  end

  test "invalid application storage and voice catalogue values are rejected" do
    assert {:error, :invalid_request} =
             evaluate([%{kind: :secure_remote_access, remote_access_version: :unknown}])

    assert {:error, :invalid_request} =
             evaluate([%{kind: :network_management, management_version: :unknown}])

    assert {:error, :invalid_request} =
             evaluate([%{kind: :industrial_protocol, industrial_auth: :unknown}])

    assert {:error, :invalid_request} =
             evaluate([%{kind: :network_storage, storage_transport: :unknown}])

    assert {:error, :invalid_request} =
             evaluate([%{kind: :voice_architecture, voice_component: :unknown}])
  end

  test "collaboration wireless zone and transmission catalogues are complete" do
    assert NetworkCryptographyDefense.signaling_protocols() == [:sip, :h323]
    assert NetworkCryptographyDefense.media_protocols() == [:srtp, :rtp]
    assert :screen_share in NetworkCryptographyDefense.conference_channels()

    assert NetworkCryptographyDefense.sharing_modes() == [
             :view_only,
             :shared_control,
             :full_control
           ]

    assert :away in NetworkCryptographyDefense.presence_states()
    assert NetworkCryptographyDefense.wireless_modes() == [:managed, :ad_hoc]
    assert NetworkCryptographyDefense.wireless_security_status(:wpa2_aes_ccmp) == :preferred
    assert NetworkCryptographyDefense.wireless_security_status(:wpa_tkip) == :interim
    assert NetworkCryptographyDefense.wireless_security_status(:wep) == :legacy
    assert NetworkCryptographyDefense.wireless_security_status(:unknown) == nil
    assert NetworkCryptographyDefense.network_zones() == [:internet, :intranet, :extranet]
    assert NetworkCryptographyDefense.network_scopes() == [:pan, :lan, :can, :man, :wan, :gan]
    assert NetworkCryptographyDefense.transmission_audience(:unicast) == :single_destination
    assert NetworkCryptographyDefense.transmission_audience(:multicast) == :selected_group
    assert NetworkCryptographyDefense.transmission_audience(:broadcast) == :whole_segment
    assert NetworkCryptographyDefense.transmission_audience(:unknown) == nil
  end

  test "complete collaboration wireless zone and transmission records allow" do
    assert {:ok, %{summary: %{allowed: 14, preferred: 3}}} =
             evaluate([
               %{
                 kind: :voice_signaling,
                 signaling_protocol: :sip,
                 signaling_authenticated: true,
                 signaling_encrypted: true,
                 call_setup_defined: true,
                 call_teardown_defined: true,
                 user_location_defined: true
               },
               %{
                 kind: :voice_media,
                 media_protocol: :srtp,
                 media_encrypted: true,
                 media_integrity_protected: true,
                 jitter_buffer_defined: true,
                 packet_loss_monitored: true
               },
               %{
                 kind: :unified_communication,
                 participant_identity_verified: true,
                 conference_access_controlled: true,
                 chat_retention_defined: true,
                 screen_share_scoped: true,
                 presence_visibility_scoped: true
               },
               %{
                 kind: :web_conference,
                 conference_channel: :screen_share,
                 conference_access_controlled: true,
                 participant_identity_verified: true,
                 recording_notice_defined: true,
                 chat_retention_defined: true,
                 screen_share_scoped: true
               },
               %{
                 kind: :video_conference,
                 conference_channel: :video,
                 conference_access_controlled: true,
                 participant_identity_verified: true,
                 media_encrypted: true,
                 recording_notice_defined: true,
                 packet_loss_monitored: true
               },
               %{
                 kind: :instant_messaging,
                 messaging_encrypted: true,
                 participant_identity_verified: true,
                 messaging_retention_defined: true,
                 file_transfer_scanned: true,
                 presence_visibility_scoped: true
               },
               %{
                 kind: :desktop_sharing,
                 sharing_mode: :view_only,
                 desktop_share_approved: true,
                 operator_identity_verified: true,
                 screen_share_scoped: true,
                 session_timeout_defined: true
               },
               %{
                 kind: :remote_assistance,
                 remote_assistance_approved: true,
                 operator_identity_verified: true,
                 session_timeout_defined: true,
                 recording_notice_defined: true,
                 screen_share_scoped: true
               },
               %{
                 kind: :presence_service,
                 presence_state: :busy,
                 presence_visibility_scoped: true,
                 presence_location_minimized: true,
                 participant_identity_verified: true
               },
               %{
                 kind: :wireless_network,
                 wireless_mode: :managed,
                 wireless_inventory_defined: true,
                 rogue_access_point_monitored: true,
                 wireless_segmented: true,
                 procurement_standard_defined: true
               },
               %{
                 kind: :wireless_security,
                 wireless_security: :wpa3,
                 peer_authenticated: true,
                 fresh_keys: true,
                 procurement_standard_defined: true
               },
               %{
                 kind: :network_zone,
                 network_zone: :extranet,
                 partner_access_scoped: true,
                 partner_access_expires: true
               },
               %{
                 kind: :network_scope,
                 network_scope: :wan,
                 scope_owner_defined: true,
                 encryption_enabled: true,
                 quality_monitored: true
               },
               %{
                 kind: :transmission_method,
                 transmission_method: :multicast,
                 transmission_audience_scoped: true,
                 multicast_group_scoped: true
               }
             ])
  end

  test "legacy wireless cleartext media and unapproved sharing deny" do
    assert {:ok, %{records: [%{decision: :deny, status: :legacy, reasons: wireless_reasons}]}} =
             evaluate([%{kind: :wireless_security, wireless_security: :wep}])

    assert :wireless_encryption_weak in wireless_reasons

    assert {:ok, %{records: [%{decision: :deny, status: :legacy, reasons: media_reasons}]}} =
             evaluate([%{kind: :voice_media, media_protocol: :rtp}])

    assert :media_unencrypted in media_reasons

    assert {:ok, %{records: [%{decision: :deny, reasons: share_reasons}]}} =
             evaluate([%{kind: :desktop_sharing, sharing_mode: :full_control}])

    assert :desktop_share_unapproved in share_reasons
    assert :desktop_full_control_granted in share_reasons

    assert {:ok, %{records: [%{decision: :deny, reasons: zone_reasons}]}} =
             evaluate([%{kind: :network_zone, network_zone: :extranet}])

    assert :extranet_partner_unscoped in zone_reasons
  end

  test "interim wireless and unscoped presence hold" do
    assert {:ok, %{records: [%{decision: :hold, reasons: reasons}]}} =
             evaluate([
               %{
                 kind: :presence_service,
                 presence_state: :available,
                 participant_identity_verified: true
               }
             ])

    assert :presence_visibility_unscoped in reasons
    assert :presence_location_exposed in reasons
  end

  test "invalid collaboration wireless zone and transmission values are rejected" do
    assert {:error, :invalid_request} =
             evaluate([%{kind: :voice_signaling, signaling_protocol: :unknown}])

    assert {:error, :invalid_request} =
             evaluate([%{kind: :voice_media, media_protocol: :unknown}])

    assert {:error, :invalid_request} =
             evaluate([%{kind: :desktop_sharing, sharing_mode: :unknown}])

    assert {:error, :invalid_request} =
             evaluate([%{kind: :presence_service, presence_state: :unknown}])

    assert {:error, :invalid_request} =
             evaluate([%{kind: :wireless_network, wireless_mode: :unknown}])

    assert {:error, :invalid_request} =
             evaluate([%{kind: :wireless_security, wireless_security: :unknown}])

    assert {:error, :invalid_request} = evaluate([%{kind: :network_zone, network_zone: :unknown}])

    assert {:error, :invalid_request} =
             evaluate([%{kind: :network_scope, network_scope: :unknown}])

    assert {:error, :invalid_request} =
             evaluate([%{kind: :transmission_method, transmission_method: :unknown}])
  end

  test "topology media access and wide area catalogues are complete" do
    assert NetworkCryptographyDefense.physical_topologies() == [
             :bus,
             :tree,
             :single_ring,
             :dual_ring,
             :star,
             :full_mesh,
             :partial_mesh
           ]

    assert NetworkCryptographyDefense.logical_topologies() == [
             :ethernet,
             :atm,
             :hdlc,
             :isdn,
             :x25
           ]

    assert NetworkCryptographyDefense.media_access_methods() == [
             :csma_persistent,
             :csma_nonpersistent,
             :csma_cd,
             :csma_ca,
             :polling
           ]

    assert NetworkCryptographyDefense.switching_methods() == [:circuit, :packet]
    assert NetworkCryptographyDefense.virtual_circuit_types() == [:permanent, :switched]
    assert NetworkCryptographyDefense.leased_line_types() == [:t1, :t3, :e1, :e3]
    assert NetworkCryptographyDefense.data_link_protocols() == [:sdlc, :hdlc]

    assert NetworkCryptographyDefense.data_link_modes() == [
             :normal_response,
             :asynchronous_response,
             :asynchronous_balanced
           ]

    assert :shdsl in NetworkCryptographyDefense.dsl_types()
    assert NetworkCryptographyDefense.topology_link_count(:full_mesh, 5) == 10
    assert NetworkCryptographyDefense.topology_link_count(:dual_ring, 5) == 10
    assert NetworkCryptographyDefense.topology_link_count(:star, 5) == 4
    assert NetworkCryptographyDefense.topology_link_count(:single_ring, 5) == 5
    assert NetworkCryptographyDefense.topology_link_count(:bus, 5) == 1
    assert NetworkCryptographyDefense.topology_link_count(:partial_mesh, 5) == nil
    assert NetworkCryptographyDefense.topology_link_count(:full_mesh, 1) == nil

    assert NetworkCryptographyDefense.topology_failure_scope(:bus, :shared_medium) ==
             :whole_segment

    assert NetworkCryptographyDefense.topology_failure_scope(:single_ring, :link) == :whole_ring
    assert NetworkCryptographyDefense.topology_failure_scope(:dual_ring, :link) == :rerouted_path

    assert NetworkCryptographyDefense.topology_failure_scope(:star, :central_device) ==
             :whole_star

    assert NetworkCryptographyDefense.topology_failure_scope(:star, :link) == :single_endpoint

    assert NetworkCryptographyDefense.topology_failure_scope(:full_mesh, :link) ==
             :direct_path_only

    assert NetworkCryptographyDefense.topology_failure_scope(:unknown, :link) == nil

    assert NetworkCryptographyDefense.media_access_collision_handling(:csma_cd) ==
             :detection_and_jam

    assert NetworkCryptographyDefense.media_access_collision_handling(:csma_ca) == :avoidance

    assert NetworkCryptographyDefense.media_access_collision_handling(:polling) ==
             :scheduled_turns

    assert NetworkCryptographyDefense.media_access_collision_handling(:unknown) == nil
    assert NetworkCryptographyDefense.leased_line_rate_mbps(:t1) == 1.544
    assert NetworkCryptographyDefense.leased_line_rate_mbps(:t3) == 44.736
    assert NetworkCryptographyDefense.leased_line_rate_mbps(:e1) == 2.048
    assert NetworkCryptographyDefense.leased_line_rate_mbps(:e3) == 34.368
    assert NetworkCryptographyDefense.leased_line_rate_mbps(:unknown) == nil
    assert NetworkCryptographyDefense.dsl_symmetry(:vdsl2) == :asymmetric
    assert NetworkCryptographyDefense.dsl_symmetry(:shdsl) == :symmetric
    assert NetworkCryptographyDefense.dsl_symmetry(:unknown) == nil
    assert NetworkCryptographyDefense.symmetric_dsl_max_rate_mbps(:sdsl) == 1.544
    assert NetworkCryptographyDefense.symmetric_dsl_max_rate_mbps(:hdsl) == 2.048
    assert NetworkCryptographyDefense.symmetric_dsl_max_rate_mbps(:shdsl) == 5.696
    assert NetworkCryptographyDefense.symmetric_dsl_max_rate_mbps(:vdsl2) == nil
  end

  test "complete topology media access and wide area records allow" do
    assert {:ok, %{summary: %{allowed: 10, preferred: 6, legacy: 1}}} =
             evaluate([
               %{
                 kind: :physical_topology,
                 physical_topology: :full_mesh,
                 topology_inventoried: true,
                 failure_impact_defined: true,
                 expansion_cost_reviewed: true
               },
               %{
                 kind: :logical_topology,
                 logical_topology: :ethernet,
                 logical_rules_defined: true,
                 physical_logical_mapped: true
               },
               %{
                 kind: :media_access,
                 media_access: :csma_ca,
                 carrier_sense_defined: true,
                 collision_handling_defined: true,
                 medium_availability_checked: true
               },
               %{
                 kind: :ethernet_segment,
                 collision_domain_scoped: true,
                 single_transmitter_enforced: true,
                 shared_media_acknowledged: true,
                 switch_isolation_defined: true
               },
               %{
                 kind: :wan_switching,
                 switching_method: :packet,
                 encryption_enabled: true,
                 packet_sequence_tracked: true,
                 reassembly_defined: true,
                 alternate_path_defined: true
               },
               %{
                 kind: :virtual_circuit,
                 virtual_circuit_type: :switched,
                 virtual_path_defined: true,
                 session_duration_defined: true,
                 circuit_teardown_defined: true,
                 encryption_enabled: true
               },
               %{
                 kind: :leased_line,
                 leased_line_type: :t3,
                 dedicated_capacity_justified: true,
                 line_rate_verified: true,
                 provider_sla_defined: true,
                 encryption_enabled: true
               },
               %{
                 kind: :data_link_protocol,
                 data_link_protocol: :hdlc,
                 data_link_mode: :asynchronous_balanced,
                 flow_control_defined: true,
                 error_correction_defined: true,
                 synchronous_link_defined: true,
                 station_roles_defined: true
               },
               %{
                 kind: :isdn_access,
                 cost_reviewed: true,
                 speed_requirement_met: true,
                 replacement_defined: true,
                 encryption_enabled: true
               },
               %{
                 kind: :digital_subscriber_line,
                 dsl_type: :vdsl2,
                 loop_length_reviewed: true,
                 symmetry_fit_defined: true,
                 line_rate_verified: true,
                 provider_equipment_secured: true,
                 encryption_enabled: true
               }
             ])
  end

  test "shared path unscoped domain and unencrypted wide area lines deny" do
    assert {:ok, %{records: [%{decision: :deny, status: :legacy, reasons: bus_reasons}]}} =
             evaluate([%{kind: :physical_topology, physical_topology: :bus}])

    assert :shared_path_without_redundancy in bus_reasons

    assert {:ok, %{records: [%{decision: :deny, reasons: ethernet_reasons}]}} =
             evaluate([%{kind: :ethernet_segment}])

    assert :collision_domain_unscoped in ethernet_reasons

    assert {:ok, %{records: [%{decision: :deny, reasons: wan_reasons}]}} =
             evaluate([%{kind: :wan_switching, switching_method: :packet}])

    assert :wan_traffic_unencrypted in wan_reasons
    assert :packet_sequence_untracked in wan_reasons

    assert {:ok, %{records: [%{decision: :deny, reasons: leased_reasons}]}} =
             evaluate([%{kind: :leased_line, leased_line_type: :e1}])

    assert :leased_line_unencrypted in leased_reasons
  end

  test "star centre polling schedule and unsupported mode hold" do
    assert {:ok, %{records: [%{decision: :hold, reasons: star_reasons}]}} =
             evaluate([
               %{
                 kind: :physical_topology,
                 physical_topology: :star,
                 topology_inventoried: true,
                 failure_impact_defined: true
               }
             ])

    assert :star_central_device_single_point in star_reasons
    assert :star_traffic_not_isolated in star_reasons

    assert {:ok, %{records: [%{decision: :hold, reasons: polling_reasons}]}} =
             evaluate([
               %{
                 kind: :media_access,
                 media_access: :polling,
                 collision_handling_defined: true
               }
             ])

    assert :polling_schedule_undefined in polling_reasons
    assert :polling_priority_undefined in polling_reasons

    assert {:ok, %{records: [%{decision: :hold, status: :legacy, reasons: sdlc_reasons}]}} =
             evaluate([
               %{
                 kind: :data_link_protocol,
                 data_link_protocol: :sdlc,
                 data_link_mode: :asynchronous_balanced,
                 flow_control_defined: true,
                 error_correction_defined: true,
                 synchronous_link_defined: true,
                 station_roles_defined: true
               }
             ])

    assert :sdlc_mode_unsupported in sdlc_reasons
  end

  test "invalid topology media access and wide area values are rejected" do
    assert {:error, :invalid_request} =
             evaluate([%{kind: :physical_topology, physical_topology: :unknown}])

    assert {:error, :invalid_request} =
             evaluate([%{kind: :logical_topology, logical_topology: :unknown}])

    assert {:error, :invalid_request} = evaluate([%{kind: :media_access, media_access: :unknown}])

    assert {:error, :invalid_request} =
             evaluate([%{kind: :wan_switching, switching_method: :unknown}])

    assert {:error, :invalid_request} =
             evaluate([%{kind: :virtual_circuit, virtual_circuit_type: :unknown}])

    assert {:error, :invalid_request} =
             evaluate([%{kind: :leased_line, leased_line_type: :unknown}])

    assert {:error, :invalid_request} =
             evaluate([%{kind: :data_link_protocol, data_link_protocol: :unknown}])

    assert {:error, :invalid_request} =
             evaluate([%{kind: :data_link_protocol, data_link_mode: :unknown}])

    assert {:error, :invalid_request} =
             evaluate([%{kind: :digital_subscriber_line, dsl_type: :unknown}])
  end

  test "wan devices cabling and signal catalogues are exact" do
    assert :mpls in NetworkCryptographyDefense.wan_technologies()
    assert :csu_dsu in NetworkCryptographyDefense.device_types()
    assert NetworkCryptographyDefense.device_layer(:hub) == :physical
    assert NetworkCryptographyDefense.device_layer(:switch) == :data_link
    assert NetworkCryptographyDefense.device_layer(:router) == :network

    assert NetworkCryptographyDefense.asymmetric_dsl_max_rates(:adsl2_plus) == %{
             download_mbps: 24,
             upload_mbps: 3.5
           }

    assert NetworkCryptographyDefense.atm_cell_bytes() == %{payload: 48, header: 5, total: 53}
    assert NetworkCryptographyDefense.mpls_provides_encryption() == false
    assert NetworkCryptographyDefense.vlan_broadcast_visible(:same_vlan) == true
    assert NetworkCryptographyDefense.vlan_broadcast_visible(:different_vlan) == false
    assert NetworkCryptographyDefense.coaxial_impedance_ohms(:digital) == 50
    assert NetworkCryptographyDefense.coaxial_impedance_ohms(:analog) == 75
    assert NetworkCryptographyDefense.cable_category_capacity_mbps(:category_6) == 1000
    assert NetworkCryptographyDefense.signal_noise_immunity(:digital) == :high
  end

  test "scoped wan edge devices vlan firewall and media allow" do
    assert {:ok, %{records: records}} =
             evaluate([
               %{
                 kind: :asymmetric_dsl,
                 dsl_type: :adsl2_plus,
                 distance_to_provider_reviewed: true,
                 download_upload_fit_defined: true,
                 line_rate_verified: true,
                 encryption_enabled: true
               },
               %{
                 kind: :cable_modem,
                 shared_medium_acknowledged: true,
                 concurrent_load_reviewed: true,
                 operating_range_reviewed: true,
                 encryption_enabled: true
               },
               %{
                 kind: :mpls_network,
                 label_path_defined: true,
                 quality_of_service_defined: true,
                 separate_encryption_defined: true,
                 encryption_enabled: true
               },
               %{
                 kind: :wan_edge,
                 demarcation_defined: true,
                 ownership_split_defined: true,
                 clock_source_defined: true,
                 provider_equipment_secured: true,
                 encryption_enabled: true
               },
               %{
                 kind: :switch,
                 switch_forwarding: :store_and_forward,
                 mac_table_monitored: true,
                 port_isolation_defined: true,
                 mac_spoofing_monitored: true
               },
               %{
                 kind: :vlan,
                 default_vlan_disabled: true,
                 trunk_secured: true,
                 broadcast_scope_defined: true,
                 inter_vlan_routing_controlled: true
               },
               %{
                 kind: :firewall,
                 firewall_type: :next_generation,
                 default_deny_defined: true,
                 spoofed_source_blocked: true,
                 services_minimized: true,
                 rule_review_defined: true,
                 perimeter_defined: true,
                 inbound_filtering_defined: true,
                 outbound_filtering_defined: true,
                 allowed_services_enumerated: true,
                 explicit_deny_defined: true,
                 per_rule_logging_defined: true,
                 high_volume_logging_scoped: true
               },
               %{
                 kind: :fiber_optic_cable,
                 physical_protection_defined: true,
                 termination_verified: true,
                 segment_length_reviewed: true
               },
               %{
                 kind: :cable_category,
                 cable_category: :category_6,
                 capacity_fit_defined: true
               },
               %{
                 kind: :signal,
                 signal_type: :digital,
                 noise_immunity_defined: true,
                 conversion_validated: true
               }
             ])

    assert Enum.all?(records, &(&1.decision == :allow))
  end

  test "unencrypted label switching hub default vlan and open firewall deny" do
    assert {:ok, %{records: [%{decision: :deny, reasons: mpls_reasons}]}} =
             evaluate([%{kind: :mpls_network}])

    assert :mpls_without_encryption in mpls_reasons

    assert {:ok, %{records: [%{decision: :deny, status: :legacy, reasons: hub_reasons}]}} =
             evaluate([%{kind: :hub}])

    assert :hub_sniffing_exposure in hub_reasons

    assert {:ok, %{records: [%{decision: :deny, reasons: vlan_reasons}]}} =
             evaluate([%{kind: :vlan}])

    assert :default_vlan_enabled in vlan_reasons

    assert {:ok, %{records: [%{decision: :deny, reasons: firewall_reasons}]}} =
             evaluate([%{kind: :firewall}])

    assert :firewall_default_allow in firewall_reasons
    assert :firewall_spoofed_source_allowed in firewall_reasons
  end

  test "cut through analog signal and legacy cable category hold or deny" do
    assert {:ok, %{records: [%{decision: :hold, reasons: switch_reasons}]}} =
             evaluate([
               %{
                 kind: :switch,
                 switch_forwarding: :cut_through,
                 mac_table_monitored: true,
                 port_isolation_defined: true,
                 mac_spoofing_monitored: true
               }
             ])

    assert :cut_through_integrity_unverified in switch_reasons

    assert {:ok, %{records: [%{decision: :hold, status: :legacy, reasons: signal_reasons}]}} =
             evaluate([
               %{
                 kind: :signal,
                 signal_type: :analog,
                 noise_immunity_defined: true,
                 conversion_validated: true
               }
             ])

    assert :analog_sampling_undefined in signal_reasons

    assert {:ok, %{records: [%{decision: :deny, status: :legacy, reasons: cable_reasons}]}} =
             evaluate([
               %{kind: :cable_category, cable_category: :category_2, capacity_fit_defined: true}
             ])

    assert :cable_category_legacy_data in cable_reasons
  end

  test "invalid wan device firewall cable and signal values are rejected" do
    assert {:error, :invalid_request} =
             evaluate([%{kind: :mpls_network, wan_technology: :unknown}])

    assert {:error, :invalid_request} =
             evaluate([%{kind: :network_device, device_type: :unknown}])

    assert {:error, :invalid_request} = evaluate([%{kind: :switch, switch_forwarding: :unknown}])
    assert {:error, :invalid_request} = evaluate([%{kind: :firewall, firewall_type: :unknown}])
    assert {:error, :invalid_request} = evaluate([%{kind: :twisted_pair, cable_type: :unknown}])

    assert {:error, :invalid_request} =
             evaluate([%{kind: :cable_category, cable_category: :unknown}])

    assert {:error, :invalid_request} = evaluate([%{kind: :signal, signal_type: :unknown}])
  end

  test "timing modes address formats and resolution directions are catalogued" do
    assert NetworkCryptographyDefense.communication_timing_modes() == [
             :asynchronous,
             :synchronous
           ]

    assert NetworkCryptographyDefense.mac_address_bits(:eui48) == 48
    assert NetworkCryptographyDefense.mac_address_bits(:eui64) == 64
    assert NetworkCryptographyDefense.mac_address_bits(:unknown) == nil
    assert NetworkCryptographyDefense.oui_bits() == 24
    assert NetworkCryptographyDefense.address_resolution_direction(:arp) == :network_to_hardware
    assert NetworkCryptographyDefense.address_resolution_direction(:rarp) == :hardware_to_network
  end

  test "framed asynchronous and synchronized synchronous timing allow" do
    assert {:ok, %{records: records}} =
             evaluate([
               %{
                 kind: :communication_timing,
                 timing_mode: :asynchronous,
                 data_rate_agreed: true,
                 start_bits_defined: true,
                 stop_bits_defined: true,
                 overhead_reviewed: true
               },
               %{
                 kind: :communication_timing,
                 timing_mode: :synchronous,
                 clock_synchronized: true,
                 overhead_reviewed: true,
                 hardware_cost_reviewed: true
               }
             ])

    assert Enum.map(records, & &1.status) == [:legacy, :preferred]
    assert Enum.all?(records, &(&1.decision == :allow))
  end

  test "unique interface addressing and validated resolution allow" do
    assert {:ok, %{records: records}} =
             evaluate([
               %{
                 kind: :interface_addressing,
                 mac_format: :eui64,
                 mac_unique: true,
                 oui_validated: true,
                 interface_inventory_defined: true,
                 ip_location_updated: true,
                 subnet_mask_defined: true,
                 address_roles_separated: true
               },
               %{
                 kind: :address_resolution,
                 resolution_protocol: :arp,
                 resolution_broadcast_scoped: true,
                 resolution_reply_validated: true,
                 resolution_cache_monitored: true,
                 router_boundary_respected: true
               }
             ])

    assert Enum.all?(records, &(&1.decision == :allow))
  end

  test "duplicate hardware address and unvalidated resolution reply deny" do
    assert {:ok, %{records: [%{decision: :deny, reasons: addressing}]}} =
             evaluate([%{kind: :interface_addressing}])

    assert :mac_address_not_unique in addressing

    assert {:ok, %{records: [%{decision: :deny, status: :legacy, reasons: resolution}]}} =
             evaluate([%{kind: :address_resolution, resolution_protocol: :rarp}])

    assert :resolution_reply_unvalidated in resolution
    assert :reverse_resolution_unjustified in resolution
  end

  test "routing families protocols convergence and scopes are catalogued" do
    assert NetworkCryptographyDefense.routing_family_of(:rip) == :distance_vector
    assert NetworkCryptographyDefense.routing_family_of(:ospf) == :link_state
    assert NetworkCryptographyDefense.routing_family_of(:bgp) == :exterior_gateway
    assert NetworkCryptographyDefense.routing_convergence(:distance_vector) == :slow
    assert NetworkCryptographyDefense.routing_convergence(:link_state) == :fast
    assert NetworkCryptographyDefense.routing_topology_scope(:distance_vector) == :neighbors_only
    assert NetworkCryptographyDefense.routing_topology_scope(:link_state) == :whole_network
    assert NetworkCryptographyDefense.rip_max_hops() == 15
    assert NetworkCryptographyDefense.rip_unreachable_hops() == 16
    assert NetworkCryptographyDefense.rip_update_seconds() == 30
    assert NetworkCryptographyDefense.rip_metric() == :hop_count
  end

  test "complete distance vector loop controls allow" do
    assert {:ok, %{records: [%{decision: :allow}]}} =
             evaluate([
               %{
                 kind: :distance_vector_routing,
                 neighbors_identified: true,
                 metrics_defined: true,
                 routing_table_protected: true,
                 convergence_monitored: true,
                 loop_prevention_defined: true,
                 split_horizon_defined: true,
                 poison_reverse_defined: true,
                 hold_down_timers_defined: true,
                 maximum_hop_defined: true
               }
             ])
  end

  test "unprevented routing loop and unprotected table deny" do
    assert {:ok, %{records: [%{decision: :deny, reasons: reasons}]}} =
             evaluate([%{kind: :distance_vector_routing}])

    assert :routing_loop_unprevented in reasons
    assert :routing_table_unprotected in reasons
  end

  test "bounded rip path allows and unreachable hop count denies" do
    assert {:ok, %{records: [%{decision: :allow, status: :legacy}]}} =
             evaluate([
               %{
                 kind: :rip_routing,
                 hop_count: 15,
                 update_interval_seconds: 30,
                 bandwidth_considered: true,
                 load_balance_defined: true,
                 maximum_hop_defined: true,
                 loop_prevention_defined: true
               }
             ])

    assert {:ok, %{records: [%{decision: :deny, reasons: reasons}]}} =
             evaluate([%{kind: :rip_routing, hop_count: 16}])

    assert :rip_destination_unreachable in reasons
    assert :rip_bandwidth_ignored in reasons
  end

  test "complete link state topology allows and is preferred" do
    assert {:ok, %{records: [%{decision: :allow, status: :preferred}]}} =
             evaluate([
               %{
                 kind: :link_state_routing,
                 topology_database_complete: true,
                 shortest_path_calculated: true,
                 topology_view_consistent: true,
                 event_updates_defined: true,
                 bandwidth_considered: true,
                 convergence_monitored: true
               }
             ])
  end

  test "authenticated exterior routing types allow" do
    base = %{
      kind: :border_gateway_routing,
      autonomous_system_defined: true,
      peer_authenticated: true,
      topology_consistency_monitored: true
    }

    assert {:ok, %{records: records}} =
             evaluate([
               Map.merge(base, %{bgp_routing_type: :inter_autonomous, peer_same_network: true}),
               Map.merge(base, %{bgp_routing_type: :intra_autonomous, exit_point_defined: true}),
               Map.merge(base, %{bgp_routing_type: :pass_through, transit_policy_defined: true})
             ])

    assert Enum.all?(records, &(&1.decision == :allow))

    assert NetworkCryptographyDefense.bgp_routing_types() == [
             :inter_autonomous,
             :intra_autonomous,
             :pass_through
           ]
  end

  test "unauthenticated exterior peer denies" do
    assert {:ok, %{records: [%{decision: :deny, reasons: reasons}]}} =
             evaluate([%{kind: :border_gateway_routing}])

    assert :routing_peer_unauthenticated in reasons
  end

  test "separated authenticated software defined control allows" do
    assert {:ok, %{records: [%{decision: :allow}]}} =
             evaluate([
               %{
                 kind: :software_defined_network,
                 network_plane: :control,
                 sdn_message: :modify_forwarding_table,
                 control_data_separated: true,
                 controller_authenticated: true,
                 controller_tls_enabled: true,
                 forwarding_table_audited: true,
                 controller_redundant: true,
                 plane_access_scoped: true
               }
             ])

    assert NetworkCryptographyDefense.network_planes() == [:control, :data]
    assert :modify_forwarding_table in NetworkCryptographyDefense.sdn_messages()
  end

  test "conflated planes and unencrypted controller deny" do
    assert {:ok, %{records: [%{decision: :deny, reasons: reasons}]}} =
             evaluate([%{kind: :software_defined_network}])

    assert :control_data_planes_conflated in reasons
    assert :sdn_controller_unauthenticated in reasons
    assert :sdn_controller_unencrypted in reasons
  end

  test "distributed cache with protected origin allows" do
    assert {:ok, %{records: [%{decision: :allow}]}} =
             evaluate([
               %{
                 kind: :content_distribution_network,
                 cache_distribution_defined: true,
                 closest_server_selected: true,
                 origin_protected: true,
                 cache_invalidation_defined: true,
                 latency_monitored: true,
                 availability_monitored: true
               }
             ])
  end

  test "unprotected cache origin denies" do
    assert {:ok, %{records: [%{decision: :deny, reasons: reasons}]}} =
             evaluate([%{kind: :content_distribution_network}])

    assert :cdn_origin_unprotected in reasons
  end

  test "authenticated remote user allows and address only access denies" do
    assert {:ok, %{records: [%{decision: :allow}]}} =
             evaluate([
               %{
                 kind: :remote_access_channel,
                 remote_access_basis: :authenticated_user,
                 remote_user_authenticated: true,
                 remote_node_authenticated: true,
                 approved_address_list_defined: true,
                 confidentiality_protected: true,
                 integrity_protected: true,
                 availability_protected: true
               }
             ])

    assert {:ok, %{records: [%{decision: :deny, status: :legacy, reasons: reasons}]}} =
             evaluate([
               %{
                 kind: :remote_access_channel,
                 remote_access_basis: :restricted_address,
                 source_address_only: true
               }
             ])

    assert :remote_access_node_only in reasons
    assert :remote_user_unauthenticated in reasons
  end

  test "encrypted authenticated virtual private network allows and is preferred" do
    assert {:ok, %{records: [%{decision: :allow, status: :preferred}]}} =
             evaluate([
               %{
                 kind: :virtual_private_network,
                 vpn_topology: :remote_access,
                 tunnel_encryption_enabled: true,
                 tunnel_endpoints_authenticated: true,
                 integrity_protected: true,
                 quality_of_service_defined: true,
                 cost_reviewed: true,
                 flexibility_reviewed: true,
                 public_network_risk_reviewed: true,
                 performance_guarantee_reviewed: true
               }
             ])

    assert :site_to_site in NetworkCryptographyDefense.vpn_topologies()
  end

  test "cleartext virtual private network denies" do
    assert {:ok, %{records: [%{decision: :deny, reasons: reasons}]}} =
             evaluate([%{kind: :virtual_private_network}])

    assert :vpn_traffic_unencrypted in reasons
    assert :vpn_endpoint_unauthenticated in reasons
  end

  test "invalid timing routing sdn remote and vpn values are rejected" do
    assert {:error, :invalid_request} =
             evaluate([%{kind: :communication_timing, timing_mode: :unknown}])

    assert {:error, :invalid_request} =
             evaluate([%{kind: :interface_addressing, mac_format: :unknown}])

    assert {:error, :invalid_request} =
             evaluate([%{kind: :address_resolution, resolution_protocol: :unknown}])

    assert {:error, :invalid_request} =
             evaluate([%{kind: :routing_protocol, routing_family: :unknown}])

    assert {:error, :invalid_request} = evaluate([%{kind: :rip_routing, hop_count: -1}])

    assert {:error, :invalid_request} =
             evaluate([%{kind: :border_gateway_routing, bgp_routing_type: :unknown}])

    assert {:error, :invalid_request} =
             evaluate([%{kind: :software_defined_network, sdn_message: :unknown}])

    assert {:error, :invalid_request} =
             evaluate([%{kind: :remote_access_channel, remote_access_basis: :unknown}])

    assert {:error, :invalid_request} =
             evaluate([%{kind: :virtual_private_network, vpn_topology: :unknown}])
  end

  test "client to site with enforced posture allows and bare client denies" do
    assert {:ok, %{records: [%{decision: :allow}]}} =
             evaluate([
               %{
                 kind: :remote_access_mode,
                 vpn_access_mode: :client_to_site,
                 client_software_installed: true,
                 border_gateway_defined: true,
                 personal_firewall_enabled: true,
                 antivirus_current: true,
                 client_posture_enforced: true
               }
             ])

    assert {:ok, %{records: [%{decision: :deny, reasons: reasons}]}} =
             evaluate([%{kind: :remote_access_mode, vpn_access_mode: :client_to_site}])

    assert :client_posture_unenforced in reasons
    assert NetworkCryptographyDefense.vpn_access_modes() == [:client_to_site, :site_to_site]
  end

  test "site to site needs both gateways" do
    assert {:ok, %{records: [%{decision: :allow}]}} =
             evaluate([
               %{
                 kind: :remote_access_mode,
                 vpn_access_mode: :site_to_site,
                 local_gateway_defined: true,
                 remote_gateway_defined: true,
                 tunnel_encryption_enabled: true,
                 tunnel_endpoints_authenticated: true
               }
             ])

    assert {:ok, %{records: [%{decision: :hold, reasons: reasons}]}} =
             evaluate([
               %{
                 kind: :remote_access_mode,
                 vpn_access_mode: :site_to_site,
                 local_gateway_defined: true,
                 tunnel_encryption_enabled: true,
                 tunnel_endpoints_authenticated: true
               }
             ])

    assert :remote_gateway_undefined in reasons
  end

  test "partner tunnel unrestricted and uninspected denies" do
    assert {:ok, %{records: [%{decision: :deny, reasons: reasons}]}} =
             evaluate([%{kind: :vpn_trust_boundary}])

    assert :partner_tunnel_unrestricted in reasons
    assert :tunnel_bypasses_inspection in reasons

    assert {:ok, %{records: [%{decision: :allow}]}} =
             evaluate([
               %{
                 kind: :vpn_trust_boundary,
                 gateway_traffic_restricted: true,
                 minimum_necessary_defined: true,
                 post_decryption_inspected: true,
                 client_posture_enforced: true
               }
             ])
  end

  test "ipsec service with replay protection allows" do
    assert {:ok, %{records: [%{decision: :allow}]}} =
             evaluate([
               %{
                 kind: :ipsec_service,
                 open_standard_used: true,
                 interoperability_verified: true,
                 confidentiality_protected: true,
                 integrity_protected: true,
                 peer_authenticated: true,
                 replay_protected: true,
                 transparent_to_infrastructure: true,
                 scale_reviewed: true
               }
             ])

    assert :anti_replay in NetworkCryptographyDefense.ipsec_services()
  end

  test "authentication header hashes immutable fields and never encrypts" do
    assert NetworkCryptographyDefense.ipsec_header_confidentiality(:authentication_header) ==
             false

    assert :confidentiality not in NetworkCryptographyDefense.ipsec_header_services(
             :authentication_header
           )

    assert {:ok, %{records: [%{decision: :allow}]}} =
             evaluate([
               %{
                 kind: :authentication_header,
                 immutable_fields_hashed: true,
                 mutable_fields_excluded: true,
                 source_address_authenticated: true,
                 integrity_protected: true,
                 sequence_tracked: true,
                 replay_protected: true,
                 rekey_before_sequence_wrap: true,
                 algorithm_negotiable: true
               }
             ])

    assert {:ok, %{records: [%{decision: :deny, reasons: reasons}]}} =
             evaluate([%{kind: :authentication_header}])

    assert :packet_source_unauthenticated in reasons
  end

  test "encapsulating payload encrypts and both null algorithms deny" do
    assert NetworkCryptographyDefense.ipsec_header_confidentiality(
             :encapsulating_security_payload
           ) == true

    assert {:ok, %{records: [%{decision: :allow, status: :preferred}]}} =
             evaluate([
               %{
                 kind: :encapsulating_security_payload,
                 payload_encrypted: true,
                 integrity_protected: true,
                 peer_authenticated: true,
                 sequence_tracked: true,
                 replay_protected: true,
                 algorithm_negotiable: true
               }
             ])

    assert {:ok, %{records: [%{decision: :deny, reasons: reasons}]}} =
             evaluate([
               %{
                 kind: :encapsulating_security_payload,
                 null_encryption_used: true,
                 null_authentication_used: true,
                 integrity_protected: true,
                 peer_authenticated: true,
                 sequence_tracked: true,
                 replay_protected: true,
                 algorithm_negotiable: true
               }
             ])

    assert :esp_protection_disabled in reasons
  end

  test "tunnel mode wraps inner packet to far gateway and transport pairs hosts" do
    assert NetworkCryptographyDefense.ipsec_modes() == [:tunnel, :transport]

    assert {:ok, %{records: [%{decision: :allow}]}} =
             evaluate([
               %{
                 kind: :ipsec_mode,
                 mode: :tunnel,
                 inner_packet_wrapped: true,
                 outer_destination_is_gateway: true,
                 remote_gateway_defined: true
               }
             ])

    assert {:ok, %{records: [%{decision: :allow}]}} =
             evaluate([
               %{
                 kind: :ipsec_mode,
                 mode: :transport,
                 host_pair_defined: true,
                 peer_authenticated: true
               }
             ])
  end

  test "layered remote access management allows and single layer holds" do
    assert {:ok, %{records: [%{decision: :allow}]}} =
             evaluate([
               %{
                 kind: :remote_access_management,
                 layered_controls_defined: true,
                 tunnel_encryption_enabled: true,
                 central_aaa_defined: true,
                 remote_control_scoped: true,
                 endpoint_authenticated: true,
                 remote_user_authenticated: true
               }
             ])

    assert {:ok, %{records: [%{decision: :deny, reasons: reasons}]}} =
             evaluate([%{kind: :remote_access_management}])

    assert :endpoint_unauthenticated in reasons
  end

  test "centralized authentication replaces per service credentials" do
    assert NetworkCryptographyDefense.aaa_functions() == [
             :authentication,
             :authorization,
             :accounting
           ]

    assert {:ok, %{records: [%{decision: :allow, status: :preferred}]}} =
             evaluate([
               %{
                 kind: :centralized_authentication,
                 aaa_protocol: :diameter,
                 central_aaa_defined: true,
                 per_service_credentials_removed: true,
                 attribute_pairs_defined: true,
                 accounting_defined: true
               }
             ])
  end

  test "aaa transports and message catalogs" do
    assert NetworkCryptographyDefense.aaa_transport(:radius) == :udp
    assert NetworkCryptographyDefense.aaa_transport(:tacacs) == :tcp
    assert NetworkCryptographyDefense.aaa_transport(:diameter) == :tcp
    assert :watchdog in NetworkCryptographyDefense.tacacs_messages()
    assert :access_challenge in NetworkCryptographyDefense.radius_messages()
    assert :diameter in NetworkCryptographyDefense.aaa_protocols()
  end

  test "tacacs radius and diameter services allow when complete" do
    assert {:ok, %{records: [%{decision: :allow}]}} =
             evaluate([
               %{
                 kind: :tacacs_service,
                 aaa_protocol: :tacacs_plus,
                 reliable_transport_used: true,
                 attribute_pairs_defined: true,
                 accounting_defined: true,
                 watchdog_defined: true
               }
             ])

    assert {:ok, %{records: [%{decision: :allow}]}} =
             evaluate([
               %{
                 kind: :radius_service,
                 challenge_handled: true,
                 accounting_defined: true,
                 status_probes_defined: true,
                 attribute_pairs_defined: true
               }
             ])

    assert {:ok, %{records: [%{decision: :allow}]}} =
             evaluate([
               %{
                 kind: :diameter_service,
                 reliable_transport_used: true,
                 attribute_pairs_defined: true,
                 error_notification_defined: true,
                 accounting_defined: true,
                 migration_path_defined: true
               }
             ])
  end

  test "plain tacacs without encryption denies" do
    assert {:ok, %{records: [%{decision: :deny, reasons: reasons}]}} =
             evaluate([
               %{
                 kind: :tacacs_service,
                 aaa_protocol: :tacacs,
                 reliable_transport_used: true,
                 attribute_pairs_defined: true,
                 accounting_defined: true,
                 watchdog_defined: true
               }
             ])

    assert :aaa_traffic_unencrypted in reasons
  end

  test "challenge response allows and password sending denies as legacy" do
    assert length(NetworkCryptographyDefense.chap_steps()) == 8

    assert {:ok, %{records: [%{decision: :allow, status: :preferred}]}} =
             evaluate([
               %{
                 kind: :link_authentication,
                 link_auth_method: :chap,
                 challenge_unpredictable: true,
                 response_computed_from_secret: true,
                 reconfirmation_defined: true,
                 replay_protected: true
               }
             ])

    assert {:ok, %{records: [%{decision: :deny, status: :legacy, reasons: reasons}]}} =
             evaluate([
               %{
                 kind: :link_authentication,
                 link_auth_method: :pap,
                 password_sent_cleartext: true
               }
             ])

    assert :password_replayable in reasons
  end

  test "point to point allows and serial legacy denies" do
    assert {:ok, %{records: [%{decision: :allow, status: :preferred}]}} =
             evaluate([
               %{
                 kind: :serial_link_protocol,
                 serial_protocol: :ppp,
                 link_auth_method: :chap,
                 error_detection_defined: true,
                 login_defined: true
               }
             ])

    assert {:ok, %{records: [%{decision: :deny, status: :legacy, reasons: reasons}]}} =
             evaluate([%{kind: :serial_link_protocol, serial_protocol: :slip}])

    assert :serial_link_legacy in reasons
  end

  test "layer two tunnel paired with encryption allows and legacy tunnel denies" do
    assert NetworkCryptographyDefense.tunnel_confidentiality(:l2tp) == false

    assert {:ok, %{records: [%{decision: :allow}]}} =
             evaluate([
               %{
                 kind: :tunneling_protocol,
                 tunnel_protocol_name: :l2tp,
                 encapsulation_defined: true,
                 control_channel_defined: true,
                 peer_authenticated: true,
                 paired_with_encryption: true
               }
             ])

    assert {:ok, %{records: [%{decision: :deny, status: :legacy, reasons: reasons}]}} =
             evaluate([%{kind: :tunneling_protocol, tunnel_protocol_name: :pptp}])

    assert :legacy_tunnel_protocol in reasons
    assert :tunnel_without_confidentiality in reasons
  end

  test "invalid vpn ipsec aaa link and tunnel values are rejected" do
    assert {:error, :invalid_request} =
             evaluate([%{kind: :remote_access_mode, vpn_access_mode: :unknown}])

    assert {:error, :invalid_request} =
             evaluate([%{kind: :ipsec_service, ipsec_header: :unknown}])

    assert {:error, :invalid_request} =
             evaluate([%{kind: :centralized_authentication, aaa_protocol: :unknown}])

    assert {:error, :invalid_request} =
             evaluate([%{kind: :radius_service, radius_message: :unknown}])

    assert {:error, :invalid_request} =
             evaluate([%{kind: :link_authentication, link_auth_method: :unknown}])

    assert {:error, :invalid_request} =
             evaluate([%{kind: :serial_link_protocol, serial_protocol: :unknown}])

    assert {:error, :invalid_request} =
             evaluate([%{kind: :tunneling_protocol, tunnel_protocol_name: :unknown}])
  end

  test "address filtering packet filtering and stateful inspection allow" do
    assert {:ok, %{records: records}} =
             evaluate([
               %{
                 kind: :layer3_address_filtering,
                 filter_direction: :inbound,
                 address_filter_basis: :bogon_source,
                 known_bad_source_blocked: true,
                 private_source_blocked: true,
                 bogon_source_blocked: true,
                 own_space_source_blocked: true,
                 external_interface_enforced: true,
                 geographic_filter_scoped: true,
                 geographic_bypass_acknowledged: true,
                 blocklist_freshness_reviewed: true,
                 false_positive_reviewed: true,
                 unused_destination_blocked: true
               },
               %{
                 kind: :packet_filtering_firewall,
                 per_packet_header_checked: true,
                 default_deny_defined: true,
                 stateless_limit_acknowledged: true,
                 complementary_controls_defined: true
               },
               %{
                 kind: :stateful_inspection_firewall,
                 state_table_defined: true,
                 connection_state_checked: true,
                 default_deny_defined: true,
                 state_capacity_reviewed: true,
                 state_expiry_defined: true
               }
             ])

    assert Enum.all?(records, &(&1.decision == :allow))
    assert Enum.at(records, 1).status == :legacy
    assert length(NetworkCryptographyDefense.bogon_ranges()) == 14
    assert "192.168.0.0/16" in NetworkCryptographyDefense.bogon_ranges()
    assert NetworkCryptographyDefense.filter_directions() == [:inbound, :outbound]
    assert :own_address_space in NetworkCryptographyDefense.address_filter_bases()
  end

  test "bogon private and own space sources accepted inbound deny" do
    assert {:ok, %{records: [%{decision: :deny, reasons: reasons}]}} =
             evaluate([%{kind: :layer3_address_filtering}])

    assert :private_source_allowed_inbound in reasons
    assert :bogon_source_allowed_inbound in reasons
    assert :own_space_source_allowed_inbound in reasons
    assert :blocklist_stale in reasons
    assert :unused_destination_open in reasons
  end

  test "packet filter as sole control and stateful without state table are caught" do
    assert {:ok, %{records: [%{decision: :hold, reasons: packet_reasons}]}} =
             evaluate([
               %{
                 kind: :packet_filtering_firewall,
                 per_packet_header_checked: true,
                 default_deny_defined: true,
                 sole_control: true
               }
             ])

    assert :packet_filter_sole_control in packet_reasons
    assert :packet_filter_without_complement in packet_reasons

    assert {:ok, %{records: [%{decision: :deny, reasons: stateful_reasons}]}} =
             evaluate([%{kind: :stateful_inspection_firewall}])

    assert :state_table_missing in stateful_reasons
    assert :stateful_default_allow in stateful_reasons
    assert :state_capacity_unreviewed in stateful_reasons
  end

  test "firewall without direction enumerated services or scoped logging is held" do
    assert {:ok, %{records: [%{decision: :hold, reasons: reasons}]}} =
             evaluate([
               %{
                 kind: :firewall,
                 firewall_type: :stateful,
                 default_deny_defined: true,
                 spoofed_source_blocked: true,
                 services_minimized: true,
                 rule_review_defined: true,
                 perimeter_defined: true
               }
             ])

    assert :firewall_inbound_unfiltered in reasons
    assert :firewall_outbound_unfiltered in reasons
    assert :firewall_services_unenumerated in reasons
    assert :firewall_logging_undefined in reasons
    assert :firewall_logging_unscoped in reasons
  end

  test "invalid filter direction and basis are rejected" do
    assert {:error, :invalid_request} =
             evaluate([%{kind: :layer3_address_filtering, filter_direction: :unknown}])

    assert {:error, :invalid_request} =
             evaluate([%{kind: :layer3_address_filtering, address_filter_basis: :unknown}])
  end

  test "proxy circuit application and next generation firewalls allow" do
    assert {:ok, %{records: records}} =
             evaluate([
               %{
                 kind: :proxy_firewall,
                 proxy_firewall_type: :application_level,
                 client_connection_terminated: true,
                 server_connection_terminated: true,
                 packet_drop_enforced: true,
                 default_deny_defined: true
               },
               %{
                 kind: :circuit_level_proxy_firewall,
                 proxy_protocol: :socks,
                 virtual_circuit_defined: true,
                 client_authenticated: true,
                 adapted_utilities_defined: true,
                 bidirectional_access_scoped: true,
                 default_deny_defined: true
               },
               %{
                 kind: :application_level_proxy_firewall,
                 proxy_protocol: :http,
                 origin_hidden: true,
                 intermediary_forwarding_defined: true,
                 dual_homed_host_defined: true,
                 session_history_recorded: true,
                 application_protocol_scoped: true,
                 layer7_filtering_defined: true,
                 default_deny_defined: true
               },
               %{
                 kind: :next_generation_firewall,
                 layer7_filtering_defined: true,
                 application_inspection_defined: true,
                 subfunction_granularity_defined: true,
                 identity_exception_scoped: true,
                 inspection_bypass_acknowledged: true,
                 stateful_complement_defined: true,
                 default_deny_defined: true
               }
             ])

    assert Enum.all?(records, &(&1.decision == :allow))
    assert Enum.at(records, 2).status == :preferred
    assert Enum.at(records, 3).status == :preferred

    assert NetworkCryptographyDefense.proxy_firewall_types() == [
             :circuit_level,
             :application_level
           ]

    assert :socks in NetworkCryptographyDefense.proxy_protocols()

    assert NetworkCryptographyDefense.firewall_layer_focus(:stateful_inspection_firewall) ==
             :layer_3_4

    assert NetworkCryptographyDefense.firewall_layer_focus(:circuit_level_proxy_firewall) ==
             :session

    assert NetworkCryptographyDefense.firewall_layer_focus(:next_generation_firewall) == :layer_7
    assert NetworkCryptographyDefense.firewall_layer_focus(:firewall) == nil
  end

  test "bastion host firewall prevention and detection allow" do
    assert {:ok, %{records: records}} =
             evaluate([
               %{
                 kind: :bastion_host,
                 public_zone_defined: true,
                 self_protection_defined: true,
                 services_minimized: true,
                 hardening_defined: true,
                 patching_current: true,
                 logging_defined: true
               },
               %{
                 kind: :host_based_firewall,
                 network_firewall_complement_defined: true,
                 tamper_protection_defined: true,
                 default_deny_defined: true,
                 logging_defined: true
               },
               %{
                 kind: :intrusion_prevention_system,
                 sensor_placement: :inline,
                 inline_placement_defined: true,
                 blocking_enforced: true,
                 application_inspection_defined: true,
                 false_positive_tuning_defined: true,
                 monitor_before_block_defined: true,
                 failover_defined: true,
                 alert_routed: true
               },
               %{
                 kind: :intrusion_detection_system,
                 intrusion_detection_method: :anomaly,
                 sensor_placement: :network_tap,
                 detection_mode: :passive,
                 traffic_copy_defined: true,
                 visibility_complete: true,
                 switch_configuration_reviewed: true,
                 performance_assessed: true,
                 alert_routed: true,
                 operator_triage_defined: true
               }
             ])

    assert Enum.all?(records, &(&1.decision == :allow))

    assert NetworkCryptographyDefense.intrusion_detection_methods() == [
             :signature,
             :protocol_behavior,
             :anomaly
           ]

    assert :inline in NetworkCryptographyDefense.sensor_placements()
    assert NetworkCryptographyDefense.detection_modes() == [:passive, :active]
  end

  test "unterminated proxy exposed origin and ngfw replacing stateful deny" do
    assert {:ok, %{records: [%{decision: :deny, reasons: proxy_reasons}]}} =
             evaluate([%{kind: :proxy_firewall}])

    assert :proxy_client_not_terminated in proxy_reasons
    assert :proxy_server_not_terminated in proxy_reasons
    assert :proxy_default_allow in proxy_reasons

    assert {:ok, %{records: [%{decision: :deny, reasons: app_reasons}]}} =
             evaluate([%{kind: :application_level_proxy_firewall, default_deny_defined: true}])

    assert :application_origin_exposed in app_reasons
    assert :session_history_unrecorded in app_reasons

    assert {:ok, %{records: [%{decision: :deny, reasons: ngfw_reasons}]}} =
             evaluate([
               %{
                 kind: :next_generation_firewall,
                 replaces_stateful_firewall: true,
                 default_deny_defined: true
               }
             ])

    assert :ngfw_replaces_stateful in ngfw_reasons
    assert :application_inspection_undefined in ngfw_reasons
    assert :stateful_complement_undefined in ngfw_reasons

    assert {:ok, %{records: [%{decision: :hold, reasons: circuit_reasons}]}} =
             evaluate([
               %{
                 kind: :circuit_level_proxy_firewall,
                 virtual_circuit_defined: true,
                 bidirectional_access_scoped: true,
                 default_deny_defined: true
               }
             ])

    assert :circuit_client_unauthenticated in circuit_reasons
    assert :adapted_utilities_undefined in circuit_reasons
  end

  test "unprotected bastion sole host firewall and passive blocking claims are caught" do
    assert {:ok, %{records: [%{decision: :deny, reasons: bastion_reasons}]}} =
             evaluate([%{kind: :bastion_host, public_zone_defined: true}])

    assert :bastion_unprotected in bastion_reasons
    assert :bastion_unpatched in bastion_reasons

    assert {:ok, %{records: [%{decision: :hold, reasons: host_reasons}]}} =
             evaluate([
               %{
                 kind: :host_based_firewall,
                 default_deny_defined: true,
                 logging_defined: true,
                 sole_control: true
               }
             ])

    assert :host_firewall_without_network_layer in host_reasons
    assert :host_firewall_sole_control in host_reasons

    assert {:ok, %{records: [%{decision: :deny, reasons: prevention_reasons}]}} =
             evaluate([%{kind: :intrusion_prevention_system, blocking_enforced: true}])

    assert :prevention_not_inline in prevention_reasons
    assert :prevention_false_positives_untuned in prevention_reasons

    assert {:ok, %{records: [%{decision: :deny, reasons: detection_reasons}]}} =
             evaluate([
               %{
                 kind: :intrusion_detection_system,
                 detection_mode: :passive,
                 passive_blocking_claimed: true
               }
             ])

    assert :passive_detection_claims_blocking in detection_reasons
    assert :detection_visibility_incomplete in detection_reasons

    assert {:ok, %{records: [%{decision: :deny, reasons: active_reasons}]}} =
             evaluate([
               %{
                 kind: :intrusion_detection_system,
                 detection_mode: :active,
                 traffic_copy_defined: true,
                 visibility_complete: true,
                 switch_configuration_reviewed: true,
                 performance_assessed: true,
                 alert_routed: true,
                 operator_triage_defined: true
               }
             ])

    assert :active_detection_without_response in active_reasons
  end

  test "invalid proxy intrusion and detection values are rejected" do
    assert {:error, :invalid_request} =
             evaluate([%{kind: :proxy_firewall, proxy_firewall_type: :unknown}])

    assert {:error, :invalid_request} =
             evaluate([%{kind: :application_level_proxy_firewall, proxy_protocol: :unknown}])

    assert {:error, :invalid_request} =
             evaluate([
               %{kind: :intrusion_detection_system, intrusion_detection_method: :unknown}
             ])

    assert {:error, :invalid_request} =
             evaluate([%{kind: :intrusion_detection_system, sensor_placement: :unknown}])

    assert {:error, :invalid_request} =
             evaluate([%{kind: :intrusion_detection_system, detection_mode: :unknown}])
  end
end
