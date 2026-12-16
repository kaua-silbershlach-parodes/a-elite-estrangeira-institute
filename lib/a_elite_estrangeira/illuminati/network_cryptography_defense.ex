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

  Seven reference layers separate physical signalling,
  data link framing and hardware addressing, network
  addressing and routing, transport sequencing and
  integrity, session establishment and recovery,
  presentation encoding and compression, and the
  application services a program requests. Each layer
  interfaces only with its neighbours and its peer, so
  a failure is located at one layer instead of the
  whole stack. The four layer internet model folds
  session, presentation and application together, keeps
  host to host transport with its ports and service
  level, routes at the internet layer, and merges data
  link with physical into network access, mapping
  network addresses to hardware addresses and bits to
  frames on copper or fibre.

  Internet protocol delivery is connectionless and
  best effort: packets are positional, header fields
  sit at fixed bit offsets, and reliability, ordering
  and connection state belong to the transport above.
  Address classes split network and host portions,
  classless notation sizes subnets flexibly, directed
  broadcast reaches every host on one segment while
  limited broadcast never crosses a router, and host
  portions of all zeros or all ones are never assigned
  to a single host. Private ranges stay inside, hide
  internal structure and leave only through address
  translation: one to one for published systems, a
  pool for many connections, or many to one with port
  translation for homes and small offices.

  Name resolution maps names to addresses and back,
  forward and reverse, through a distributed hierarchy
  from root to top level to subdomain to host, because
  a single table is a single point of failure. The
  protocol carries no built in authentication, so
  spoofed replies, cache poisoning and domain hijack
  redirect trusted names to hostile addresses unless
  transaction and port entropy, response validation,
  authenticated records, protected registration and
  monitoring prove every answer before it is cached
  or followed.

  Authenticated name records prove origin authority and
  data integrity through a chain of trust, and prove
  that an absent record truly does not exist instead of
  leaving absence indistinguishable from failure. They
  do not encrypt the answer, so confidentiality is
  never assumed from validation alone, and an
  unvalidated fallback never replaces a failed proof.

  A 128 bit address space restores globally unique
  addressing, hierarchical delegation and route
  aggregation. Hexadecimal groups compress repeated
  zero groups once, prefix, subnet and interface parts
  stay distinct, and autoconfiguration derives a unique
  interface identifier without exposing a stable
  hardware identity. Tunnelling one address family
  over another and translating between families both
  authenticate their endpoints and gateways. The fixed
  header carries version, traffic class, flow label,
  payload length, next header, hop limit and both
  addresses, and every extension header in the chain
  is validated before the payload is trusted.

  Datagram transport is connectionless and best
  effort: low overhead, no delivery guarantee, and
  loss or reordering tolerated only where the
  application detects timeout and retries safely. Its
  eight byte header carries both ports, length and
  checksum, and known service ports never imply a
  trusted sender. Stream transport is connection
  oriented and reliable: a three way handshake opens
  the session, sequence and acknowledgement numbers
  order and confirm data, flags signal urgent data,
  acknowledgement, push, reset, synchronisation,
  finish and congestion response, and anomalous flag
  combinations are treated as suspicious. Well known
  ports name services, ephemeral ports name temporary
  clients, and a service on an unexpected port is
  verified rather than assumed.

  A socket pair of source and destination address
  and port uniquely identifies one connection. A
  synchronisation probe answered by synchronisation
  and acknowledgement means open, reset and
  acknowledgement means closed, and silence means
  filtered or unknown, never proof of either state.
  Control messages report errors and network
  information by type and code, essential types stay
  available while dangerous types are filtered, an
  echo reply proves a host active while no reply
  proves nothing under filtering, and path probes
  with rising hop limits reveal each responding hop
  while silent hops and shared egress points are read
  as filtering and topology, not absence. Reliable
  streams, fast datagrams and diagnostic control
  messages each fit different work, and capture
  residue beyond them is examined, not ignored.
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
    :encapsulation,
    :osi_layer,
    :tcp_ip_layer,
    :ip_packet,
    :ipv4_address,
    :broadcast_address,
    :private_addressing,
    :network_address_translation,
    :name_resolution,
    :dns_security,
    :dnssec_validation,
    :ipv6_address,
    :ipv6_header,
    :ipv6_transition,
    :udp_datagram,
    :tcp_connection,
    :tcp_header,
    :tcp_flags,
    :port_scan,
    :socket_pair,
    :icmp_message,
    :ping_probe,
    :traceroute_path,
    :transport_protocol
  ]
  @numbering_base [:binary, :octal, :decimal, :hexadecimal]
  @layer_model [:osi, :tcp_ip]
  @osi_layer [:physical, :data_link, :network, :transport, :session, :presentation, :application]
  @tcp_ip_layer [:network_access, :internet, :host_to_host_transport, :application]
  @ipv4_class [:class_a, :class_b, :class_c, :class_d, :class_e]
  @broadcast_type [:directed, :limited]
  @nat_type [:one_to_one, :pool, :many_to_one]
  @resolution_method [:host_table, :dns]
  @dns_query [:forward, :reverse]
  @ipv6_prefix [:link_local, :multicast, :global_unicast, :ipv6_to_ipv4_gateway]
  @ipv6_transition [:tunnel, :translation]
  @next_header [:tcp, :udp, :icmp, :esp, :ah, :destination_options]
  @transport_protocol [:tcp, :udp, :icmp]
  @port_class [:well_known, :ephemeral]
  @tcp_flag [:urg, :ack, :psh, :rst, :syn, :fin, :ece, :cwr, :ns]
  @scan_response [:syn_ack, :rst_ack, :no_response]
  @icmp_purpose [:error_report, :network_information, :flow_control, :rerouting]
  @icmp_message [:echo_request, :echo_reply, :destination_unreachable, :time_exceeded]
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
    :payload_intact,
    :layer_function_defined,
    :adjacent_interfaces_defined,
    :peer_communication_defined,
    :layer_security_defined,
    :client_server_defined,
    :ports_defined,
    :transport_service_defined,
    :routing_defined,
    :address_mapping_defined,
    :frame_format_defined,
    :medium_interface_defined,
    :header_positional,
    :header_length_checked,
    :source_address_present,
    :destination_address_present,
    :best_effort_acknowledged,
    :reliability_delegated,
    :cidr_notation_used,
    :network_host_split_defined,
    :subnet_sized,
    :address_unique,
    :reserved_class_respected,
    :broadcast_scoped,
    :router_forwarding_blocked,
    :host_bits_checked,
    :broadcast_rate_limited,
    :private_range_used,
    :internal_structure_hidden,
    :egress_translation_defined,
    :private_not_routed_publicly,
    :mapping_defined,
    :pool_sized,
    :port_mapping_unique,
    :inbound_rules_defined,
    :hierarchy_defined,
    :forward_lookup_defined,
    :reverse_lookup_defined,
    :resolver_configured,
    :host_table_maintained,
    :distributed_resolution,
    :response_authenticated,
    :transaction_id_randomized,
    :source_port_randomized,
    :cache_validation_defined,
    :registrar_protected,
    :spoofing_monitored,
    :hijack_monitored,
    :authenticated_records_validated,
    :resolver_allowlisted,
    :origin_authority_validated,
    :data_integrity_validated,
    :chain_of_trust_validated,
    :authenticated_denial_validated,
    :confidentiality_not_assumed,
    :unvalidated_fallback_blocked,
    :prefix_delegation_defined,
    :route_aggregation_defined,
    :autoconfiguration_defined,
    :interface_id_unique,
    :hardware_identity_hidden,
    :compression_canonical,
    :header_fixed_length_checked,
    :traffic_class_defined,
    :flow_label_defined,
    :payload_length_checked,
    :next_header_chain_validated,
    :hop_limit_enforced,
    :tunnel_endpoint_authenticated,
    :translation_gateway_defined,
    :transition_monitored,
    :connectionless_acknowledged,
    :loss_tolerated,
    :reordering_tolerated,
    :application_retry_defined,
    :datagram_length_checked,
    :checksum_validated,
    :service_port_expected,
    :sender_not_trusted_by_port,
    :handshake_completed,
    :session_established,
    :reliable_delivery_defined,
    :failure_notified,
    :sequence_numbers_tracked,
    :acknowledgement_numbers_tracked,
    :header_options_checked,
    :flag_combination_valid,
    :urgent_flag_justified,
    :reset_handling_defined,
    :graceful_finish_defined,
    :congestion_response_defined,
    :scan_authorized,
    :scan_scope_defined,
    :silence_treated_unknown,
    :source_port_present,
    :destination_port_present,
    :connection_uniquely_identified,
    :type_code_defined,
    :error_reporting_defined,
    :essential_types_allowed,
    :dangerous_types_filtered,
    :echo_reply_received,
    :blocked_traffic_considered,
    :absence_treated_inconclusive,
    :tcp_fallback_defined,
    :ttl_incremented,
    :silent_hop_tolerated,
    :multiple_probes_per_hop,
    :shared_egress_compared,
    :path_mapping_authorized,
    :reliability_fit_defined,
    :query_type_fit_defined,
    :diagnostic_fit_defined,
    :protocol_id_reviewed,
    :capture_residue_examined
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

  @spec osi_layers() :: [atom()]
  def osi_layers, do: @osi_layer

  @spec tcp_ip_layers() :: [atom()]
  def tcp_ip_layers, do: @tcp_ip_layer

  @spec ipv4_classes() :: [atom()]
  def ipv4_classes, do: @ipv4_class

  @spec broadcast_types() :: [atom()]
  def broadcast_types, do: @broadcast_type

  @spec nat_types() :: [atom()]
  def nat_types, do: @nat_type

  @spec dns_query_types() :: [atom()]
  def dns_query_types, do: @dns_query

  @spec ipv6_prefixes() :: [atom()]
  def ipv6_prefixes, do: @ipv6_prefix

  @spec ipv6_transition_methods() :: [atom()]
  def ipv6_transition_methods, do: @ipv6_transition

  @spec next_headers() :: [atom()]
  def next_headers, do: @next_header

  @spec transport_protocols() :: [atom()]
  def transport_protocols, do: @transport_protocol

  @spec port_classes() :: [atom()]
  def port_classes, do: @port_class

  @spec tcp_flags() :: [atom()]
  def tcp_flags, do: @tcp_flag

  @spec scan_responses() :: [atom()]
  def scan_responses, do: @scan_response

  @spec icmp_purposes() :: [atom()]
  def icmp_purposes, do: @icmp_purpose

  @spec icmp_messages() :: [atom()]
  def icmp_messages, do: @icmp_message

  @spec ipv6_header_fields() :: [atom()]
  def ipv6_header_fields do
    [
      :version,
      :traffic_class,
      :flow_label,
      :payload_length,
      :next_header,
      :hop_limit,
      :source_address,
      :destination_address
    ]
  end

  @spec udp_header_fields() :: [atom()]
  def udp_header_fields, do: [:source_port, :destination_port, :length, :checksum]

  @spec tcp_header_fields() :: [atom()]
  def tcp_header_fields do
    [:source_port, :destination_port, :sequence_number, :acknowledgement_number, :flags]
  end

  @spec udp_service_ports() :: %{atom() => pos_integer() | [pos_integer()]}
  def udp_service_ports, do: %{dns: 53, ntp: 123, bootp: [67, 68], snmp: 161}

  @spec tcp_service_ports() :: %{atom() => pos_integer()}
  def tcp_service_ports do
    %{
      ftp_data: 20,
      ftp: 21,
      ssh: 22,
      telnet: 23,
      smtp: 25,
      dns: 53,
      finger: 79,
      http: 80,
      https: 443
    }
  end

  @spec port_class(pos_integer()) :: atom() | nil
  def port_class(port) when is_integer(port) and port >= 1 and port < 1024, do: :well_known
  def port_class(port) when is_integer(port) and port >= 1024 and port <= 65_535, do: :ephemeral
  def port_class(_port), do: nil

  @spec scan_port_state(atom()) :: atom() | nil
  def scan_port_state(:syn_ack), do: :open
  def scan_port_state(:rst_ack), do: :closed
  def scan_port_state(:no_response), do: :filtered_or_unknown
  def scan_port_state(_response), do: nil

  @spec osi_to_tcp_ip(atom()) :: atom() | nil
  def osi_to_tcp_ip(layer) when layer in [:physical, :data_link], do: :network_access
  def osi_to_tcp_ip(:network), do: :internet
  def osi_to_tcp_ip(:transport), do: :host_to_host_transport

  def osi_to_tcp_ip(layer) when layer in [:session, :presentation, :application],
    do: :application

  def osi_to_tcp_ip(_layer), do: nil

  @spec tcp_ip_to_osi(atom()) :: [atom()]
  def tcp_ip_to_osi(:network_access), do: [:physical, :data_link]
  def tcp_ip_to_osi(:internet), do: [:network]
  def tcp_ip_to_osi(:host_to_host_transport), do: [:transport]
  def tcp_ip_to_osi(:application), do: [:session, :presentation, :application]
  def tcp_ip_to_osi(_layer), do: []

  defp valid_record?(%{} = record) do
    Map.get(record, :kind) in @kinds and
      Map.get(record, :protocol, :ikev2) in @protocol and
      Map.get(record, :mode, :tunnel) in @mode and
      Map.get(record, :hash, :sha256) in @hash and
      Map.get(record, :numbering_base, :binary) in @numbering_base and
      Map.get(record, :layer_model, :tcp_ip) in @layer_model and
      Map.get(record, :osi_layer, :network) in @osi_layer and
      Map.get(record, :tcp_ip_layer, :internet) in @tcp_ip_layer and
      Map.get(record, :ipv4_class, :class_c) in @ipv4_class and
      Map.get(record, :broadcast_type, :limited) in @broadcast_type and
      Map.get(record, :nat_type, :many_to_one) in @nat_type and
      Map.get(record, :resolution_method, :dns) in @resolution_method and
      Map.get(record, :dns_query, :forward) in @dns_query and
      Map.get(record, :ipv6_prefix, :global_unicast) in @ipv6_prefix and
      Map.get(record, :ipv6_transition, :tunnel) in @ipv6_transition and
      Map.get(record, :next_header, :tcp) in @next_header and
      Map.get(record, :transport_protocol, :tcp) in @transport_protocol and
      Map.get(record, :port_class, :ephemeral) in @port_class and
      Map.get(record, :tcp_flag, :syn) in @tcp_flag and
      Map.get(record, :scan_response, :no_response) in @scan_response and
      Map.get(record, :icmp_purpose, :error_report) in @icmp_purpose and
      Map.get(record, :icmp_message, :echo_request) in @icmp_message and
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
      |> osi_reasons(record)
      |> tcp_ip_reasons(record)
      |> ip_packet_reasons(record)
      |> ipv4_reasons(record)
      |> broadcast_reasons(record)
      |> private_reasons(record)
      |> nat_reasons(record)
      |> resolution_reasons(record)
      |> dns_security_reasons(record)
      |> dnssec_reasons(record)
      |> ipv6_address_reasons(record)
      |> ipv6_header_reasons(record)
      |> ipv6_transition_reasons(record)
      |> udp_reasons(record)
      |> tcp_connection_reasons(record)
      |> tcp_header_reasons(record)
      |> tcp_flag_reasons(record)
      |> port_scan_reasons(record)
      |> socket_pair_reasons(record)
      |> icmp_reasons(record)
      |> ping_reasons(record)
      |> traceroute_reasons(record)
      |> transport_protocol_reasons(record)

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

  defp status(%{kind: :dns_security} = record) do
    if flag(record, :response_authenticated) and
         flag(record, :authenticated_records_validated),
       do: :preferred,
       else: :standard
  end

  defp status(%{kind: :ipv4_address, ipv4_class: class})
       when class in [:class_d, :class_e],
       do: :reserved

  defp status(%{kind: :dnssec_validation} = record) do
    if flag(record, :origin_authority_validated) and
         flag(record, :data_integrity_validated) and
         flag(record, :authenticated_denial_validated),
       do: :preferred,
       else: :standard
  end

  defp status(%{kind: :ipv6_address, ipv6_prefix: :multicast}), do: :reserved
  defp status(%{kind: :port_scan, scan_response: :syn_ack}), do: :open
  defp status(%{kind: :port_scan, scan_response: :rst_ack}), do: :closed
  defp status(%{kind: :port_scan, scan_response: :no_response}), do: :filtered_or_unknown

  defp status(%{kind: :ping_probe} = record) do
    if flag(record, :echo_reply_received), do: :active, else: :inconclusive
  end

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

  defp osi_reasons(reasons, %{kind: :osi_layer} = record) do
    reasons
    |> add_unless(flag(record, :layer_function_defined), :layer_function_undefined)
    |> add_unless(flag(record, :adjacent_interfaces_defined), :layer_interface_undefined)
    |> add_unless(flag(record, :peer_communication_defined), :peer_communication_undefined)
    |> add_unless(flag(record, :layer_security_defined), :layer_security_undefined)
  end

  defp osi_reasons(reasons, _record), do: reasons

  defp tcp_ip_reasons(reasons, %{kind: :tcp_ip_layer} = record) do
    reasons
    |> add_unless(flag(record, :client_server_defined), :client_server_undefined)
    |> add_unless(flag(record, :ports_defined), :ports_undefined)
    |> add_unless(flag(record, :transport_service_defined), :transport_service_undefined)
    |> add_unless(flag(record, :routing_defined), :routing_undefined)
    |> add_unless(flag(record, :address_mapping_defined), :address_mapping_undefined)
    |> add_unless(flag(record, :frame_format_defined), :frame_format_undefined)
    |> add_unless(flag(record, :medium_interface_defined), :medium_interface_undefined)
  end

  defp tcp_ip_reasons(reasons, _record), do: reasons

  defp ip_packet_reasons(reasons, %{kind: :ip_packet} = record) do
    reasons
    |> add_unless(flag(record, :header_positional), :packet_header_not_positional)
    |> add_unless(flag(record, :header_length_checked), :packet_header_length_unchecked)
    |> add_unless(flag(record, :source_address_present), :packet_source_absent)
    |> add_unless(flag(record, :destination_address_present), :packet_destination_absent)
    |> add_unless(flag(record, :best_effort_acknowledged), :best_effort_assumed_reliable)
    |> add_unless(flag(record, :reliability_delegated), :reliability_not_delegated)
  end

  defp ip_packet_reasons(reasons, _record), do: reasons

  defp ipv4_reasons(reasons, %{kind: :ipv4_address} = record) do
    reasons
    |> add_unless(flag(record, :cidr_notation_used), :cidr_notation_absent)
    |> add_unless(flag(record, :network_host_split_defined), :network_host_split_undefined)
    |> add_unless(flag(record, :subnet_sized), :subnet_unsized)
    |> add_unless(flag(record, :address_unique), :address_not_unique)
    |> add_unless(flag(record, :reserved_class_respected), :reserved_class_misused)
  end

  defp ipv4_reasons(reasons, _record), do: reasons

  defp broadcast_reasons(reasons, %{kind: :broadcast_address} = record) do
    reasons
    |> add_unless(flag(record, :broadcast_scoped), :broadcast_unscoped)
    |> add_unless(flag(record, :router_forwarding_blocked), :broadcast_forwarded)
    |> add_unless(flag(record, :host_bits_checked), :host_bits_unchecked)
    |> add_unless(flag(record, :broadcast_rate_limited), :broadcast_unlimited)
  end

  defp broadcast_reasons(reasons, _record), do: reasons

  defp private_reasons(reasons, %{kind: :private_addressing} = record) do
    reasons
    |> add_unless(flag(record, :private_range_used), :private_range_unused)
    |> add_unless(flag(record, :internal_structure_hidden), :internal_structure_exposed)
    |> add_unless(flag(record, :egress_translation_defined), :egress_translation_undefined)
    |> add_unless(flag(record, :private_not_routed_publicly), :private_address_routed_publicly)
  end

  defp private_reasons(reasons, _record), do: reasons

  defp nat_reasons(reasons, %{kind: :network_address_translation} = record) do
    reasons
    |> add_unless(flag(record, :mapping_defined), :translation_mapping_undefined)
    |> add_unless(flag(record, :pool_sized), :translation_pool_unsized)
    |> add_unless(flag(record, :port_mapping_unique), :port_mapping_not_unique)
    |> add_unless(flag(record, :inbound_rules_defined), :inbound_translation_undefined)
    |> add_unless(flag(record, :internal_structure_hidden), :translated_structure_exposed)
  end

  defp nat_reasons(reasons, _record), do: reasons

  defp resolution_reasons(reasons, %{kind: :name_resolution} = record) do
    reasons
    |> add_unless(flag(record, :hierarchy_defined), :resolution_hierarchy_undefined)
    |> add_unless(flag(record, :forward_lookup_defined), :forward_lookup_undefined)
    |> add_unless(flag(record, :reverse_lookup_defined), :reverse_lookup_undefined)
    |> add_unless(flag(record, :resolver_configured), :resolver_unconfigured)
    |> add_unless(flag(record, :host_table_maintained), :host_table_unmaintained)
    |> add_unless(flag(record, :distributed_resolution), :resolution_single_point)
  end

  defp resolution_reasons(reasons, _record), do: reasons

  defp dns_security_reasons(reasons, %{kind: :dns_security} = record) do
    reasons
    |> add_unless(flag(record, :response_authenticated), :dns_response_unauthenticated)
    |> add_unless(flag(record, :transaction_id_randomized), :dns_transaction_predictable)
    |> add_unless(flag(record, :source_port_randomized), :dns_source_port_predictable)
    |> add_unless(flag(record, :cache_validation_defined), :dns_cache_unvalidated)
    |> add_unless(flag(record, :registrar_protected), :domain_registration_unprotected)
    |> add_unless(flag(record, :spoofing_monitored), :dns_spoofing_unmonitored)
    |> add_unless(flag(record, :hijack_monitored), :domain_hijack_unmonitored)
    |> add_unless(
      flag(record, :authenticated_records_validated),
      :dns_records_unvalidated
    )
    |> add_unless(flag(record, :resolver_allowlisted), :dns_resolver_untrusted)
  end

  defp dns_security_reasons(reasons, _record), do: reasons

  defp dnssec_reasons(reasons, %{kind: :dnssec_validation} = record) do
    reasons
    |> add_unless(flag(record, :origin_authority_validated), :dnssec_origin_unvalidated)
    |> add_unless(flag(record, :data_integrity_validated), :dnssec_integrity_unvalidated)
    |> add_unless(flag(record, :chain_of_trust_validated), :dnssec_chain_unvalidated)
    |> add_unless(flag(record, :authenticated_denial_validated), :dnssec_denial_unvalidated)
    |> add_unless(flag(record, :confidentiality_not_assumed), :dnssec_confidentiality_assumed)
    |> add_unless(flag(record, :unvalidated_fallback_blocked), :dnssec_fallback_unvalidated)
  end

  defp dnssec_reasons(reasons, _record), do: reasons

  defp ipv6_address_reasons(reasons, %{kind: :ipv6_address} = record) do
    reasons
    |> add_unless(flag(record, :prefix_delegation_defined), :ipv6_prefix_undelegated)
    |> add_unless(flag(record, :route_aggregation_defined), :ipv6_routes_unaggregated)
    |> add_unless(flag(record, :autoconfiguration_defined), :ipv6_autoconfiguration_undefined)
    |> add_unless(flag(record, :interface_id_unique), :ipv6_interface_id_not_unique)
    |> add_unless(flag(record, :hardware_identity_hidden), :ipv6_hardware_identity_exposed)
    |> add_unless(flag(record, :compression_canonical), :ipv6_compression_noncanonical)
    |> add_unless(flag(record, :subnet_sized), :ipv6_subnet_unsized)
    |> add_unless(flag(record, :address_unique), :ipv6_address_not_unique)
  end

  defp ipv6_address_reasons(reasons, _record), do: reasons

  defp ipv6_header_reasons(reasons, %{kind: :ipv6_header} = record) do
    reasons
    |> add_unless(flag(record, :header_fixed_length_checked), :ipv6_header_length_unchecked)
    |> add_unless(flag(record, :traffic_class_defined), :ipv6_traffic_class_undefined)
    |> add_unless(flag(record, :flow_label_defined), :ipv6_flow_label_undefined)
    |> add_unless(flag(record, :payload_length_checked), :ipv6_payload_length_unchecked)
    |> add_unless(flag(record, :next_header_chain_validated), :ipv6_next_header_unvalidated)
    |> add_unless(flag(record, :hop_limit_enforced), :ipv6_hop_limit_unenforced)
    |> add_unless(flag(record, :source_address_present), :ipv6_source_absent)
    |> add_unless(flag(record, :destination_address_present), :ipv6_destination_absent)
  end

  defp ipv6_header_reasons(reasons, _record), do: reasons

  defp ipv6_transition_reasons(reasons, %{kind: :ipv6_transition} = record) do
    reasons
    |> add_unless(flag(record, :tunnel_endpoint_authenticated), :ipv6_tunnel_endpoint_untrusted)
    |> add_unless(flag(record, :translation_gateway_defined), :ipv6_translation_gateway_undefined)
    |> add_unless(flag(record, :transition_monitored), :ipv6_transition_unmonitored)
    |> add_unless(flag(record, :next_header_chain_validated), :ipv6_transition_chain_unvalidated)
  end

  defp ipv6_transition_reasons(reasons, _record), do: reasons

  defp udp_reasons(reasons, %{kind: :udp_datagram} = record) do
    reasons
    |> add_unless(flag(record, :connectionless_acknowledged), :udp_delivery_assumed)
    |> add_unless(flag(record, :loss_tolerated), :udp_loss_not_tolerated)
    |> add_unless(flag(record, :reordering_tolerated), :udp_reordering_not_tolerated)
    |> add_unless(flag(record, :application_retry_defined), :udp_retry_undefined)
    |> add_unless(flag(record, :source_port_present), :udp_source_port_absent)
    |> add_unless(flag(record, :destination_port_present), :udp_destination_port_absent)
    |> add_unless(flag(record, :datagram_length_checked), :udp_length_unchecked)
    |> add_unless(flag(record, :checksum_validated), :udp_checksum_unvalidated)
    |> add_unless(flag(record, :service_port_expected), :udp_service_port_unexpected)
    |> add_unless(flag(record, :sender_not_trusted_by_port), :udp_sender_trusted_by_port)
  end

  defp udp_reasons(reasons, _record), do: reasons

  defp tcp_connection_reasons(reasons, %{kind: :tcp_connection} = record) do
    reasons
    |> add_unless(flag(record, :handshake_completed), :tcp_handshake_incomplete)
    |> add_unless(flag(record, :session_established), :tcp_session_unestablished)
    |> add_unless(flag(record, :reliable_delivery_defined), :tcp_reliability_undefined)
    |> add_unless(flag(record, :failure_notified), :tcp_failure_silent)
  end

  defp tcp_connection_reasons(reasons, _record), do: reasons

  defp tcp_header_reasons(reasons, %{kind: :tcp_header} = record) do
    reasons
    |> add_unless(flag(record, :source_port_present), :tcp_source_port_absent)
    |> add_unless(flag(record, :destination_port_present), :tcp_destination_port_absent)
    |> add_unless(flag(record, :sequence_numbers_tracked), :tcp_sequence_untracked)
    |> add_unless(flag(record, :acknowledgement_numbers_tracked), :tcp_acknowledgement_untracked)
    |> add_unless(flag(record, :header_length_checked), :tcp_header_length_unchecked)
    |> add_unless(flag(record, :header_options_checked), :tcp_header_options_unchecked)
    |> add_unless(flag(record, :service_port_expected), :tcp_service_port_unexpected)
  end

  defp tcp_header_reasons(reasons, _record), do: reasons

  defp tcp_flag_reasons(reasons, %{kind: :tcp_flags} = record) do
    reasons
    |> add_unless(flag(record, :flag_combination_valid), :tcp_flag_combination_anomalous)
    |> add_unless(flag(record, :urgent_flag_justified), :tcp_urgent_unjustified)
    |> add_unless(flag(record, :reset_handling_defined), :tcp_reset_unhandled)
    |> add_unless(flag(record, :graceful_finish_defined), :tcp_finish_undefined)
    |> add_unless(flag(record, :congestion_response_defined), :tcp_congestion_undefined)
  end

  defp tcp_flag_reasons(reasons, _record), do: reasons

  defp port_scan_reasons(reasons, %{kind: :port_scan} = record) do
    reasons
    |> add_unless(flag(record, :scan_authorized), :port_scan_unauthorized)
    |> add_unless(flag(record, :scan_scope_defined), :port_scan_scope_undefined)
    |> add_unless(flag(record, :silence_treated_unknown), :port_scan_silence_misread)
  end

  defp port_scan_reasons(reasons, _record), do: reasons

  defp socket_pair_reasons(reasons, %{kind: :socket_pair} = record) do
    reasons
    |> add_unless(flag(record, :source_address_present), :socket_source_address_absent)
    |> add_unless(flag(record, :source_port_present), :socket_source_port_absent)
    |> add_unless(flag(record, :destination_address_present), :socket_destination_address_absent)
    |> add_unless(flag(record, :destination_port_present), :socket_destination_port_absent)
    |> add_unless(flag(record, :connection_uniquely_identified), :socket_pair_not_unique)
  end

  defp socket_pair_reasons(reasons, _record), do: reasons

  defp icmp_reasons(reasons, %{kind: :icmp_message} = record) do
    reasons
    |> add_unless(flag(record, :type_code_defined), :icmp_type_code_undefined)
    |> add_unless(flag(record, :error_reporting_defined), :icmp_error_reporting_undefined)
    |> add_unless(flag(record, :essential_types_allowed), :icmp_essential_blocked)
    |> add_unless(flag(record, :dangerous_types_filtered), :icmp_dangerous_unfiltered)
  end

  defp icmp_reasons(reasons, _record), do: reasons

  defp ping_reasons(reasons, %{kind: :ping_probe} = record) do
    reasons
    |> add_unless(flag(record, :blocked_traffic_considered), :ping_blocking_ignored)
    |> add_unless(flag(record, :absence_treated_inconclusive), :ping_absence_misread)
    |> add_unless(flag(record, :tcp_fallback_defined), :ping_fallback_undefined)
  end

  defp ping_reasons(reasons, _record), do: reasons

  defp traceroute_reasons(reasons, %{kind: :traceroute_path} = record) do
    reasons
    |> add_unless(flag(record, :ttl_incremented), :traceroute_ttl_not_incremented)
    |> add_unless(flag(record, :silent_hop_tolerated), :traceroute_silent_hop_misread)
    |> add_unless(flag(record, :multiple_probes_per_hop), :traceroute_single_probe)
    |> add_unless(flag(record, :shared_egress_compared), :traceroute_egress_uncompared)
    |> add_unless(flag(record, :path_mapping_authorized), :traceroute_mapping_unauthorized)
  end

  defp traceroute_reasons(reasons, _record), do: reasons

  defp transport_protocol_reasons(reasons, %{kind: :transport_protocol} = record) do
    reasons
    |> add_unless(flag(record, :reliability_fit_defined), :transport_reliability_fit_undefined)
    |> add_unless(flag(record, :query_type_fit_defined), :transport_query_fit_undefined)
    |> add_unless(flag(record, :diagnostic_fit_defined), :transport_diagnostic_fit_undefined)
    |> add_unless(flag(record, :protocol_id_reviewed), :transport_protocol_id_unreviewed)
    |> add_unless(flag(record, :capture_residue_examined), :transport_capture_residue_ignored)
  end

  defp transport_protocol_reasons(reasons, _record), do: reasons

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
    :payload_not_intact,
    :layer_function_undefined,
    :packet_source_absent,
    :packet_destination_absent,
    :address_not_unique,
    :broadcast_unscoped,
    :private_address_routed_publicly,
    :dns_response_unauthenticated,
    :dns_cache_unvalidated,
    :domain_registration_unprotected,
    :dns_records_unvalidated,
    :dnssec_origin_unvalidated,
    :dnssec_integrity_unvalidated,
    :dnssec_fallback_unvalidated,
    :ipv6_interface_id_not_unique,
    :ipv6_address_not_unique,
    :ipv6_hop_limit_unenforced,
    :ipv6_tunnel_endpoint_untrusted,
    :udp_checksum_unvalidated,
    :udp_sender_trusted_by_port,
    :tcp_handshake_incomplete,
    :tcp_sequence_untracked,
    :tcp_flag_combination_anomalous,
    :port_scan_unauthorized,
    :port_scan_silence_misread,
    :socket_pair_not_unique,
    :icmp_essential_blocked,
    :ping_absence_misread,
    :traceroute_mapping_unauthorized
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
