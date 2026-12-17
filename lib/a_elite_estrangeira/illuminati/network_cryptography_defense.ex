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

  Application protocols carry their own protection or
  expose everything. Secure remote access authenticates
  the peer by key, encrypts and integrity protects the
  session, and its first version stays legacy because
  interception defeats it. Secure mail signs and
  encrypts at the endpoints and crosses ordinary servers
  unchanged, so protection depends on endpoint support
  and validated certificates, never on the transit
  server. Transport security above the transport layer
  only exists where the application codes support for
  it and enrols in a public key infrastructure, with
  backward compatibility reviewed instead of assumed.

  Cleartext services name their own risk. Terminal,
  file, mail and unauthenticated transfer services send
  credentials and data readable to any observer, an
  active data channel reverses the expected connection
  direction through firewalls while a passive channel
  follows the client, and a transfer service without
  authentication denies outright. Network management
  polls devices or receives their traps, shared
  community strings in cleartext with known defaults
  expose configuration to readers and change to
  writers, and only the authenticated, encrypted,
  integrity protected version is preferred. Some
  protocols span several layers at once, so defensive
  classification records every layer spanned instead of
  forcing one.

  Industrial control protocols move data and commands
  between central stations and remote equipment, open
  standards keep vendors interoperable instead of
  locking the operator to one, and the authentication
  mode is a version and risk attribute: shared keys
  alone stay legacy beside public key infrastructure,
  commands authenticate, and the control network stays
  segmented from everything else.

  Network storage splits by access level. File level
  access shares whole files and directories, often from
  a dedicated appliance with redundant disks, while
  block level access presents network units like local
  disks over a dedicated fabric. The transport decides
  reach: a dedicated fabric segments by construction,
  encapsulation on the local link is not routable, and
  block access over the internet protocol routes
  anywhere, so logical units carry their own access
  control and expected service ports are verified.

  Voice over data networks digitalises speech between
  adapters, network telephones and computers, converges
  voice, video and data on one infrastructure whose
  quality follows the network, and keeps traditional
  lines as fallback where reliability demands it. The
  exchange is the weak point: remote maintenance with
  a known access number and default password invites
  call abuse on the company account, exposes voice
  messages, and pivots into internal systems when the
  exchange touches the data network. Multifunction
  devices that fax, copy, print and scan abandon
  sensitive documents in the open, separate their
  functions uncertainly, and bridge into the internal
  network when connected.

  Voice architectures deploy closed between network
  peers, through an external provider interconnect,
  hybrid beside a traditional exchange in phases, or
  as a software exchange routing every call. Media
  gateways convert between packet and circuit networks,
  registrar servers locate users who may be anywhere,
  proxies guard the public and private boundary and
  translate addresses, message servers hold voice mail,
  and endpoints identify by address and hardware, which
  is weak identity alone. Consolidating every role into
  one device concentrates the surface. Signalling
  negotiates through the servers while media flows
  directly between endpoints, so monitoring and quality
  policy watch both paths, because either alone misses
  half the call.

  Voice signalling sets up, locates and tears down
  calls while media carries the packetized voice
  itself, so both planes need authentication,
  encryption and integrity, and neither inherits
  protection from the other. Unified communication
  folds voice, video, messaging, presence, desktop
  sharing and conferencing into one surface, which
  means one compromised identity can reach every
  channel unless access, retention, recording notice
  and sharing scope are defined per channel.
  Presence reveals availability and location, so its
  visibility is scoped and minimized. Remote
  assistance and desktop sharing hand another party
  the screen or the controls, so approval, operator
  identity, view only defaults and session timeout
  decide whether help stays help.

  Wireless networks run managed through access
  points or ad hoc between peers, and the radio
  boundary is the room, the street and beyond.
  Legacy wireless encryption with a shared key
  falls to patient capture and recovery, interim
  protection only stretched old hardware, and
  current practice requires strong authenticated
  encryption, inventoried access points, rogue
  detection, segmentation from wired trust and a
  procurement standard that refuses weaker gear.
  An open or legacy wireless network denies.

  Trust zones name who may reach what: the public
  internet reaches everyone, an intranet serves
  internal users on private infrastructure, and an
  extranet exposes selected services to named
  partners under scoped, expiring access, never to
  the public. Network scope runs from personal and
  local through campus and metropolitan to wide
  area and global, and ownership, latency and
  administrative control change with scope, so each
  segment names its owner. Transmission reaches
  one destination by unicast, a chosen group by
  multicast or every host on the segment by
  broadcast, and the wider the audience the tighter
  the scope, rate limit and justification required.

  Physical topology names the wiring and logical
  topology names the communication rules running over
  that wiring, and the two are inventoried separately
  because either can change without the other. A bus
  shares one medium with every node, a tree joins
  shared branches, and a single ring passes traffic
  node to node, so one break can silence the whole
  segment or ring. A second ring reroutes around a
  failure. A star gives each endpoint its own link to
  a central device: one cable failure isolates one
  endpoint, the centre is a single point of failure,
  wiring alone never guarantees traffic isolation,
  and every added endpoint costs its own cable run.
  A full mesh links every node to every other node
  for the highest redundancy at the highest wiring
  cost, while a partial mesh links selected pairs and
  balances redundancy against cost. Link counts,
  failure scope and expansion cost are computed from
  the layout, never assumed.

  Logical topologies such as ethernet, asynchronous
  transfer, high level data link control, integrated
  services and packet switched legacy rules define
  how signals move over the wiring. Media access
  decides who may transmit on a shared medium.
  Carrier sense listens first: persistent access
  retries at once when no acknowledgement returns,
  non persistent access waits a random interval, and
  collision detection monitors while sending, jams
  every station quiet on a collision and backs off
  randomly before retrying. Wireless cannot detect
  collisions the same way, so collision avoidance
  transmits only when the medium is judged free.
  Polling removes contention by schedule: a primary
  grants each secondary its turn, skips silent
  stations and polls priority stations more often.
  Ethernet is baseband shared media, one transmitter
  at a time inside one collision domain, and that
  domain stays scoped and switch isolated.

  Wide area links choose circuit or packet
  switching. A circuit reserves a dedicated path for
  the session and suits constant connections, while
  packets carry sequence numbers over the best
  available route, reroute around failures and
  reassemble in order at the destination, suiting
  bursty traffic. Virtual circuits keep one path for
  the session: permanent circuits stay connected and
  skip setup overhead, switched circuits establish,
  transfer and terminate on demand. Leased lines
  reserve point to point capacity whether used or
  not, at verified rates, and still encrypt because
  dedicated never means private. Data link protocols
  run at layer two over synchronous serial links:
  the older synchronous protocol polls under a
  primary station in normal response mode only,
  while its successor adds flow control, error
  correction and asynchronous response and balanced
  modes where stations share responsibility.

  Integrated services lines carried data over
  telephone wiring at high cost and low speed, so
  cost, proven speed and a replacement path decide
  whether one stays. Digital subscriber lines run
  broadband over the same wiring: asymmetric
  varieties download faster than they upload,
  symmetric varieties match both directions at
  leased line equivalent rates, and distance from
  the provider equipment decides the speed actually
  achieved, so loop length, symmetry fit and the
  verified rate are recorded before the line is
  trusted.

  Asymmetric subscriber lines favour download over
  upload and lose speed with distance, cable modems
  share one coaxial segment among neighbours so load
  decides rate, and legacy packet networks built in
  error correction that modern transports repeat.
  Fixed size cells trade overhead for predictable
  quality, label switching forwards by label without
  encrypting anything, and the demarcation point
  splits provider duty from customer duty at the
  wide area edge, with clocking owned by the
  provider side. Repeaters and hubs repeat without
  intelligence and expose every frame to every port,
  bridges learn hardware addresses per segment,
  switches learn them per port and isolate traffic,
  virtual networks isolate broadcast logically with
  the default network disabled, routers forward
  between logical networks by network address, and
  firewalls between networks deny by default, block
  spoofed sources and expose only needed services.
  Coaxial, twisted pair and fibre media differ in
  interference immunity, impedance, category
  capacity and reach, crossover wiring joins exactly
  two devices, and sampled digital signals resist
  the noise and distortion that degrade analog ones.

  Asynchronous communication sends sequential level
  changes without a shared clock, so both ends agree
  the data rate and start and stop bits frame each
  unit and expose clock drift. Synchronous
  communication shares electronic clock timing, needs
  no start or stop bits per byte, carries less
  overhead at higher rates, and pays for that
  efficiency in synchronisation hardware.

  Every interface carries two addresses for two
  layers. The hardware address is usually forty eight
  bits, sixty four in extended form, with a twenty
  four bit organisational prefix and a vendor assigned
  remainder designed globally unique and fixed to the
  interface. The network address is thirty two or one
  hundred twenty eight bits, splits network from host
  only together with its mask, is configured, and
  changes when the host changes location. Neither
  address derives from the other: resolution asks the
  local segment, by broadcast frame that routers do
  not forward, which hardware address owns a network
  address, and the reverse question is legacy.
  Unvalidated replies are spoofing, so caches are
  monitored and replies checked against inventory.

  Routers exchange path information by protocol.
  Distance vector routers know only neighbours, share
  tables, choose by simple metrics such as hop count,
  update periodically whether anything changed or
  not, and converge slowly, which lets inconsistent
  entries form loops until a maximum hop count, split
  horizon, poison reverse and hold down timers bound
  them. The basic distance vector protocol caps hops
  at fifteen, calls sixteen unreachable, updates
  neighbours every thirty seconds, load balances equal
  metrics, and ignores bandwidth, so fewer hops can
  mean a far slower path. Link state routers hold the
  whole topology, calculate shortest paths weighing
  bandwidth and congestion, update on events, and
  converge fast from a consistent shared picture, at
  the cost of complexity. Between autonomous systems
  under single administration, exterior routing peers
  across systems on a shared network, within one
  system to choose exit points, or through a transit
  system that is neither origin nor destination, and
  every peer authenticates and keeps a consistent
  topology view.

  Software defined networking separates the control
  plane, which decides routes, from the data plane,
  which forwards packets, and moves decisions to a
  remote controller. That controller is a critical
  asset: its channel authenticates and encrypts, its
  forwarding table changes are audited, its access is
  scoped by plane, and its failure is redundant, or
  one compromise rewrites every path. Distributed
  caching brings content closer to users, selects the
  nearest healthy cache, cuts latency and raises
  availability, and still protects the origin and
  invalidates stale copies, because a fast wrong
  answer is still wrong.

  Remote access protects confidentiality, integrity
  and availability for users outside. Restricting by
  source address authenticates the node, never the
  user, so an approved address list alone denies as
  identity. A virtual private network encrypts at one
  end, crosses the public network as ciphertext and
  decrypts at the other, trading private circuit cost
  and lead time for rapid flexible setup, while
  quality of service, performance guarantees and
  total cost are reviewed rather than assumed,
  because encryption hides content from the very
  inspection quality mechanisms relied on.

  Remote access takes two shapes. Client to site
  joins one travelling or home device, running
  client software, to a gateway at the corporate
  border. Site to site joins whole networks with a
  gateway at each side: the local gateway encrypts
  and forwards, the remote gateway decrypts and
  delivers inside, and the inner packet sees the
  tunnel as one hop. A tunnel never earns blind
  trust in the other end. Unrestricted site to site
  access fits only one organisation under one
  policy; a partner tunnel is filtered at the
  gateway to the minimum the business need
  requires. Encryption that stops eavesdropping
  also blinds firewalls, intrusion detection,
  antivirus and web filters, so decrypted traffic
  is inspected after termination. The trusted
  client is the weak end: home machines are loosely
  configured, and a compromised one pivots through
  its own tunnel, so personal firewall and
  antivirus posture are enforced before admission.

  Network layer security is an open, interoperable
  standard, transparent to the infrastructure and
  scaled from small to very large networks. It
  gives confidentiality, integrity and origin
  authentication, and it defeats replay, where a
  captured message is resent to repeat its effect
  without being read. Two headers divide the work.
  The authentication header keyed-hashes every
  field that does not change in transit, source
  address included, so spoofed sources fail the
  integrity check value, while fields that change,
  such as time to live, stay outside the hash. It
  authenticates and detects tampering and replay
  by sequence number, rekeying before the thirty
  two bit sequence wraps, but it encrypts nothing.
  The encapsulating payload concentrates on the
  message contents, encrypting everything above
  the network level and hashing only what sits
  inside its own message, so addresses stay
  outside its check. Either service can be nulled,
  cleartext payload or empty authentication field,
  never both, because both null disables the
  protection entirely. Algorithms stay negotiable
  so the standard outlives any one cipher.
  Transport mode protects host to host with the
  header after the network header; tunnel mode
  wraps a whole packet inside a new one addressed
  to the far gateway, which unwraps and routes it
  onward.

  Securing mobile remote access layers several
  technologies: encrypted transmission over public
  networks, central authentication services that
  decide who connects and what they may reach,
  remote control protocols once connected, and
  user and endpoint authentication at the port.
  Centralised control replaces per service
  credential checks. One family runs over a
  reliable transport with start, continue and reply
  authentication, attribute value pair
  authorisation, and accounting start, stop, more
  and watchdog records; its successor variant
  encrypts everything and carries full accounting
  separation. Another family runs over datagrams
  with access request, accept, reject and
  challenge, accounting request and response, and
  status probes. Its successor overcomes the
  datagram limits with reliable transport, richer
  attribute pairs and error notification, without
  direct backward compatibility, so applications
  migrate rather than interoperate unchanged.

  Link authentication decides what crosses the
  wire. Sending the actual password, even hashed
  first, lets a sniffer replay the captured value
  and authenticate as the user. Challenge response
  never sends the password: the server issues an
  unpredictable challenge, the client answers from
  challenge and password together, the server
  computes the expected answer from its stored
  secret, identical answers grant access, and
  reconfirmation repeats with a fresh challenge,
  so a replayed handshake fails. Serial line
  framing carried datagrams without error
  detection and was replaced by a point to point
  protocol that adds login, password, error
  correction and both authentication methods at
  the data link layer. Tunnelling that protocol
  over a network uses generic routing encapsulation
  with a separate control channel; the layer two
  successor merges two earlier tunnelling designs,
  focuses on authentication, provides no
  confidentiality by itself, pairs with network
  layer encryption for secrecy, and also runs over
  non network layer media.

  A perimeter firewall is the first overt device inbound
  and the last outbound, screening fast before more
  capable layers whose features cost speed and add
  complexity. Inbound traffic is denied by default and
  holes are punched only for enumerated public services.
  An explicit early block can spare a large rule base
  from evaluating high-volume drops, and logging is
  scoped per rule so high-volume low-risk traffic does
  not drown the record. Filtering runs both directions.

  Address filtering drops what cannot be legitimate at
  the external interface: sources with a known bad
  history, private, bogon and own-space sources arriving
  from outside, and regions without business need, while
  unused public destinations are blocked or sent to a
  honeypot. Geographic blocking is bypassed by
  tunnelling and blocklists age, so freshness and false
  positives are reviewed; bypassable never means useless.
  The bogon catalog is reviewed periodically because
  special ranges change over time.

  Packet filtering examines each packet alone by header
  information, fast and without memory, so assumptions
  replace context and attacks slip past; it complements
  other controls and never stands alone. Stateful
  inspection keeps a state table of crossing traffic and
  decides from connection state instead of assumptions,
  more secure and slower, with table capacity reviewed
  as the price of that security.

  A proxy firewall terminates communication instead of
  forwarding it: one connection faces the client, another
  faces the server, and traffic can be filtered or dropped
  at that termination point. A circuit level proxy builds
  a virtual circuit at the session layer, authenticates the
  client and needs adapted utilities, without application
  proxy software. An application level proxy works at
  layer seven for named protocols, hides the origin,
  records session history and usually sits on a dual
  homed host. A next generation firewall is instrumented
  for layer seven application inspection, deciding by
  application and subfunction with identity scoped
  exceptions instead of coarse port or address blocks,
  while inspection stays imperfect and bypassable. It
  complements the stateful firewall and never replaces it
  by declaration.

  A bastion host stands in the public zone exposed to
  attack and must protect itself with minimized services,
  hardening, patching and logging. A host based firewall
  adds a defense in depth layer on the protected host
  beside the network firewall, so disabling the local
  control still leaves the network layer standing. An
  intrusion prevention system sits inline and blocks
  suspect traffic, so false positives become self imposed
  outages and blocking precision, tuning and failover are
  reviewed before enforcement. An intrusion detection
  system observes a copy of traffic from a mirrored port
  or tap, recognizes signature, protocol behavior and
  anomaly patterns, and alerts an operator; passive
  detection never claims to block, and active response
  needs a defined reset or firewall reconfiguration path.
  Visibility gaps in switched segments are blind spots.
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
    :transport_protocol,
    :secure_remote_access,
    :secure_email,
    :secure_application,
    :cleartext_protocol,
    :network_management,
    :multilayer_protocol,
    :industrial_protocol,
    :network_storage,
    :voice_over_ip,
    :telephony_exchange,
    :multifunction_device,
    :voice_architecture,
    :voice_signaling,
    :voice_media,
    :unified_communication,
    :web_conference,
    :video_conference,
    :instant_messaging,
    :desktop_sharing,
    :remote_assistance,
    :presence_service,
    :wireless_network,
    :wireless_security,
    :network_zone,
    :network_scope,
    :transmission_method,
    :physical_topology,
    :logical_topology,
    :media_access,
    :ethernet_segment,
    :wan_switching,
    :virtual_circuit,
    :leased_line,
    :data_link_protocol,
    :isdn_access,
    :digital_subscriber_line,
    :asymmetric_dsl,
    :cable_modem,
    :legacy_packet_network,
    :atm_network,
    :mpls_network,
    :wan_edge,
    :network_device,
    :repeater,
    :hub,
    :bridge,
    :switch,
    :vlan,
    :router,
    :firewall,
    :coaxial_cable,
    :twisted_pair,
    :fiber_optic_cable,
    :crossover_cable,
    :cable_category,
    :signal,
    :communication_timing,
    :interface_addressing,
    :address_resolution,
    :routing_protocol,
    :distance_vector_routing,
    :rip_routing,
    :link_state_routing,
    :border_gateway_routing,
    :routing_comparison,
    :software_defined_network,
    :content_distribution_network,
    :remote_access_channel,
    :virtual_private_network,
    :remote_access_mode,
    :vpn_trust_boundary,
    :ipsec_service,
    :authentication_header,
    :encapsulating_security_payload,
    :ipsec_mode,
    :remote_access_management,
    :centralized_authentication,
    :tacacs_service,
    :radius_service,
    :diameter_service,
    :link_authentication,
    :serial_link_protocol,
    :tunneling_protocol,
    :layer3_address_filtering,
    :packet_filtering_firewall,
    :stateful_inspection_firewall,
    :proxy_firewall,
    :circuit_level_proxy_firewall,
    :application_level_proxy_firewall,
    :next_generation_firewall,
    :bastion_host,
    :host_based_firewall,
    :intrusion_prevention_system,
    :intrusion_detection_system
  ]
  @proxy_firewall_type [:circuit_level, :application_level]
  @proxy_protocol [:http, :smtp, :ftp, :socks]
  @intrusion_detection_method [:signature, :protocol_behavior, :anomaly]
  @sensor_placement [:span_port, :network_tap, :inline]
  @detection_mode [:passive, :active]
  @filter_direction [:inbound, :outbound]
  @address_filter_basis [
    :known_bad_history,
    :private_source,
    :bogon_source,
    :own_address_space,
    :geographic_region,
    :unused_destination
  ]
  @bogon_range [
    "0.0.0.0/8",
    "10.0.0.0/8",
    "100.64.0.0/10",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.0.0.0/24",
    "192.0.2.0/24",
    "192.168.0.0/16",
    "198.18.0.0/15",
    "198.51.100.0/24",
    "203.0.113.0/24",
    "224.0.0.0/4",
    "240.0.0.0/4"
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
  @remote_access_version [:ssh_v2, :ssh_v1]
  @cleartext_service [:telnet, :ftp, :smtp, :tftp]
  @file_transfer_mode [:passive, :active]
  @management_version [:snmp_v3, :snmp_v2c, :snmp_v1]
  @management_mode [:polling, :trap]
  @industrial_auth [:pki, :preshared_key]
  @storage_access [:file_level, :block_level]
  @storage_transport [:dedicated_fabric, :ethernet_link, :tcp_ip]
  @voice_endpoint [:ip_phone, :analog_adapter, :softphone]
  @voice_architecture_type [
    :closed_peer,
    :provider_interconnect,
    :hybrid_phased,
    :software_exchange
  ]
  @voice_component [
    :media_gateway,
    :registrar_server,
    :proxy_server,
    :message_server,
    :endpoint_device
  ]
  @signaling_protocol [:sip, :h323]
  @media_protocol [:srtp, :rtp]
  @conference_channel [:presentation, :audio, :chat, :screen_share, :video]
  @sharing_mode [:view_only, :shared_control, :full_control]
  @presence_state [:available, :busy, :away, :offline]
  @wireless_mode [:managed, :ad_hoc]
  @wireless_security [:wpa3, :wpa2_aes_ccmp, :wpa_tkip, :wep, :open]
  @network_zone [:internet, :intranet, :extranet]
  @network_scope [:pan, :lan, :can, :man, :wan, :gan]
  @transmission_method [:unicast, :multicast, :broadcast]
  @physical_topology [:bus, :tree, :single_ring, :dual_ring, :star, :full_mesh, :partial_mesh]
  @logical_topology [:ethernet, :atm, :hdlc, :isdn, :x25]
  @media_access [:csma_persistent, :csma_nonpersistent, :csma_cd, :csma_ca, :polling]
  @switching_method [:circuit, :packet]
  @virtual_circuit_type [:permanent, :switched]
  @leased_line_type [:t1, :t3, :e1, :e3]
  @data_link_protocol [:sdlc, :hdlc]
  @data_link_mode [:normal_response, :asynchronous_response, :asynchronous_balanced]
  @dsl_type [:adsl, :adsl2, :adsl2_plus, :vdsl, :vdsl2, :sdsl, :hdsl, :shdsl, :vdsl3, :vdsl_plus]
  @wan_technology [:asymmetric_dsl, :cable_modem, :x25, :frame_relay, :atm, :mpls]
  @device_type [:repeater, :hub, :bridge, :switch, :router, :firewall, :modem, :csu_dsu]
  @switch_forwarding [:store_and_forward, :cut_through]
  @firewall_type [:packet_filtering, :stateful, :proxy, :next_generation]
  @cable_type [
    :coaxial,
    :unshielded_twisted_pair,
    :shielded_twisted_pair,
    :fiber_optic,
    :crossover
  ]
  @cable_category [
    :category_1,
    :category_2,
    :category_3,
    :category_4,
    :category_5,
    :category_5e,
    :category_6
  ]
  @signal_type [:analog, :digital]
  @timing_mode [:asynchronous, :synchronous]
  @mac_format [:eui48, :eui64]
  @resolution_protocol [:arp, :rarp]
  @routing_family [:distance_vector, :link_state, :exterior_gateway]
  @routing_protocol_name [:rip, :ospf, :bgp]
  @bgp_routing_type [:inter_autonomous, :intra_autonomous, :pass_through]
  @network_plane [:control, :data]
  @sdn_message [:packet_received, :send_packet_out, :modify_forwarding_table, :get_stats]
  @remote_access_basis [:restricted_address, :authenticated_user]
  @vpn_topology [:site_to_site, :remote_access, :host_to_host]
  @vpn_access_mode [:client_to_site, :site_to_site]
  @ipsec_header [:authentication_header, :encapsulating_security_payload]
  @ipsec_service [:confidentiality, :integrity, :origin_authentication, :anti_replay]
  @aaa_protocol [:tacacs, :tacacs_plus, :radius, :diameter]
  @aaa_function [:authentication, :authorization, :accounting]
  @tacacs_message [:start, :continue, :reply, :request, :response, :stop, :more, :watchdog]
  @radius_message [
    :access_request,
    :access_accept,
    :access_reject,
    :accounting_request,
    :accounting_response,
    :access_challenge,
    :status_server,
    :status_client
  ]
  @link_auth_method [:pap, :chap]
  @serial_protocol [:slip, :ppp]
  @tunnel_protocol_name [:pptp, :l2tp, :l2f]
  @transmission_scheme [:baseband, :broadband]
  @edge_role [:dte, :dce]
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
    :capture_residue_examined,
    :key_authentication_defined,
    :cipher_choice_reviewed,
    :compression_reviewed,
    :host_identity_verified,
    :message_signed,
    :message_encrypted,
    :endpoint_support_defined,
    :server_transit_preserved,
    :sender_certificate_validated,
    :application_support_coded,
    :pki_enrollment_defined,
    :backward_compatibility_reviewed,
    :protection_above_transport_defined,
    :cleartext_credentials_exposed,
    :unauthenticated_transfer,
    :data_channel_direction_defined,
    :firewall_path_reviewed,
    :replacement_defined,
    :polling_defined,
    :trap_defined,
    :default_community_present,
    :read_community_scoped,
    :write_community_scoped,
    :management_auth_defined,
    :layers_spanned_defined,
    :single_layer_not_forced,
    :cross_layer_controls_defined,
    :vendor_interoperability_defined,
    :control_commands_authenticated,
    :key_mode_reviewed,
    :network_segmented,
    :access_level_defined,
    :fabric_segmented,
    :redundancy_defined,
    :logical_unit_access_controlled,
    :routability_reviewed,
    :dedicated_switching_defined,
    :storage_port_expected,
    :endpoint_inventoried,
    :convergence_reviewed,
    :private_link_defined,
    :fallback_line_defined,
    :quality_monitored,
    :codec_reviewed,
    :remote_maintenance_protected,
    :default_password_present,
    :toll_abuse_monitored,
    :voicemail_access_protected,
    :internal_pivot_blocked,
    :function_separation_defined,
    :document_retrieval_enforced,
    :abandoned_document_exposed,
    :network_bridge_blocked,
    :deployment_model_defined,
    :component_roles_defined,
    :consolidation_risk_reviewed,
    :signaling_path_monitored,
    :media_path_monitored,
    :provider_interconnect_reviewed,
    :endpoint_identity_verified,
    :signaling_authenticated,
    :signaling_encrypted,
    :call_setup_defined,
    :call_teardown_defined,
    :user_location_defined,
    :media_encrypted,
    :media_integrity_protected,
    :jitter_buffer_defined,
    :packet_loss_monitored,
    :conference_access_controlled,
    :recording_notice_defined,
    :chat_retention_defined,
    :screen_share_scoped,
    :participant_identity_verified,
    :messaging_encrypted,
    :messaging_retention_defined,
    :file_transfer_scanned,
    :desktop_share_approved,
    :session_timeout_defined,
    :remote_assistance_approved,
    :operator_identity_verified,
    :presence_visibility_scoped,
    :presence_location_minimized,
    :wireless_inventory_defined,
    :rogue_access_point_monitored,
    :wireless_segmented,
    :procurement_standard_defined,
    :partner_access_scoped,
    :partner_access_expires,
    :public_exposure_monitored,
    :scope_owner_defined,
    :transmission_audience_scoped,
    :broadcast_rate_limited,
    :multicast_group_scoped,
    :topology_inventoried,
    :failure_impact_defined,
    :central_device_redundant,
    :traffic_isolation_defined,
    :expansion_cost_reviewed,
    :redundant_path_defined,
    :logical_rules_defined,
    :physical_logical_mapped,
    :legacy_protocol_reviewed,
    :carrier_sense_defined,
    :collision_handling_defined,
    :jam_signal_defined,
    :random_backoff_defined,
    :acknowledgement_checked,
    :polling_priority_defined,
    :polling_schedule_defined,
    :medium_availability_checked,
    :collision_domain_scoped,
    :single_transmitter_enforced,
    :shared_media_acknowledged,
    :switch_isolation_defined,
    :dedicated_circuit_justified,
    :packet_sequence_tracked,
    :reassembly_defined,
    :alternate_path_defined,
    :constant_connection_justified,
    :virtual_path_defined,
    :session_duration_defined,
    :setup_overhead_reviewed,
    :circuit_teardown_defined,
    :dedicated_capacity_justified,
    :line_rate_verified,
    :provider_sla_defined,
    :flow_control_defined,
    :error_correction_defined,
    :primary_station_defined,
    :synchronous_link_defined,
    :station_roles_defined,
    :cost_reviewed,
    :speed_requirement_met,
    :loop_length_reviewed,
    :symmetry_fit_defined,
    :provider_equipment_secured,
    :distance_to_provider_reviewed,
    :download_upload_fit_defined,
    :shared_medium_acknowledged,
    :concurrent_load_reviewed,
    :operating_range_reviewed,
    :overhead_reviewed,
    :replacement_defined,
    :quality_of_service_defined,
    :label_path_defined,
    :separate_encryption_defined,
    :demarcation_defined,
    :ownership_split_defined,
    :clock_source_defined,
    :device_inventoried,
    :device_layer_defined,
    :management_secured,
    :signal_regeneration_defined,
    :segment_length_reviewed,
    :tap_use_approved,
    :mac_table_monitored,
    :unknown_flood_scoped,
    :same_segment_exposure_reviewed,
    :port_isolation_defined,
    :frame_integrity_verified,
    :mac_spoofing_monitored,
    :default_vlan_disabled,
    :trunk_secured,
    :broadcast_scope_defined,
    :inter_vlan_routing_controlled,
    :route_policy_defined,
    :anti_spoofing_defined,
    :perimeter_defined,
    :default_deny_defined,
    :spoofed_source_blocked,
    :services_minimized,
    :rule_review_defined,
    :impedance_matched,
    :interference_reviewed,
    :termination_verified,
    :shielding_defined,
    :physical_protection_defined,
    :two_devices_only,
    :transmit_receive_crossed,
    :temporary_use_scoped,
    :capacity_fit_defined,
    :sampling_defined,
    :noise_immunity_defined,
    :conversion_validated,
    :data_rate_agreed,
    :start_bits_defined,
    :stop_bits_defined,
    :clock_synchronized,
    :overhead_reviewed,
    :hardware_cost_reviewed,
    :mac_unique,
    :oui_validated,
    :interface_inventory_defined,
    :ip_location_updated,
    :subnet_mask_defined,
    :address_roles_separated,
    :resolution_broadcast_scoped,
    :resolution_reply_validated,
    :resolution_cache_monitored,
    :router_boundary_respected,
    :reverse_resolution_justified,
    :neighbors_identified,
    :metrics_defined,
    :routing_table_protected,
    :convergence_monitored,
    :loop_prevention_defined,
    :split_horizon_defined,
    :poison_reverse_defined,
    :hold_down_timers_defined,
    :maximum_hop_defined,
    :bandwidth_considered,
    :load_balance_defined,
    :topology_database_complete,
    :shortest_path_calculated,
    :topology_view_consistent,
    :event_updates_defined,
    :autonomous_system_defined,
    :peer_same_network,
    :exit_point_defined,
    :transit_policy_defined,
    :topology_consistency_monitored,
    :control_data_separated,
    :controller_authenticated,
    :controller_tls_enabled,
    :forwarding_table_audited,
    :controller_redundant,
    :plane_access_scoped,
    :cache_distribution_defined,
    :closest_server_selected,
    :origin_protected,
    :cache_invalidation_defined,
    :latency_monitored,
    :availability_monitored,
    :remote_user_authenticated,
    :remote_node_authenticated,
    :approved_address_list_defined,
    :source_address_only,
    :confidentiality_protected,
    :availability_protected,
    :tunnel_encryption_enabled,
    :tunnel_endpoints_authenticated,
    :quality_of_service_defined,
    :flexibility_reviewed,
    :public_network_risk_reviewed,
    :performance_guarantee_reviewed,
    :client_software_installed,
    :border_gateway_defined,
    :local_gateway_defined,
    :remote_gateway_defined,
    :peer_same_organization,
    :gateway_traffic_restricted,
    :minimum_necessary_defined,
    :post_decryption_inspected,
    :personal_firewall_enabled,
    :antivirus_current,
    :client_posture_enforced,
    :open_standard_used,
    :interoperability_verified,
    :transparent_to_infrastructure,
    :scale_reviewed,
    :sequence_tracked,
    :rekey_before_sequence_wrap,
    :immutable_fields_hashed,
    :mutable_fields_excluded,
    :source_address_authenticated,
    :payload_encrypted,
    :null_encryption_used,
    :null_authentication_used,
    :algorithm_negotiable,
    :inner_packet_wrapped,
    :outer_destination_is_gateway,
    :host_pair_defined,
    :layered_controls_defined,
    :central_aaa_defined,
    :remote_control_scoped,
    :endpoint_authenticated,
    :per_service_credentials_removed,
    :attribute_pairs_defined,
    :accounting_defined,
    :watchdog_defined,
    :challenge_handled,
    :status_probes_defined,
    :reliable_transport_used,
    :error_notification_defined,
    :migration_path_defined,
    :password_sent_cleartext,
    :challenge_unpredictable,
    :response_computed_from_secret,
    :reconfirmation_defined,
    :error_detection_defined,
    :login_defined,
    :control_channel_defined,
    :encapsulation_defined,
    :paired_with_encryption,
    :inbound_filtering_defined,
    :outbound_filtering_defined,
    :allowed_services_enumerated,
    :explicit_deny_defined,
    :per_rule_logging_defined,
    :high_volume_logging_scoped,
    :known_bad_source_blocked,
    :private_source_blocked,
    :bogon_source_blocked,
    :own_space_source_blocked,
    :external_interface_enforced,
    :geographic_filter_scoped,
    :geographic_bypass_acknowledged,
    :blocklist_freshness_reviewed,
    :false_positive_reviewed,
    :unused_destination_blocked,
    :per_packet_header_checked,
    :stateless_limit_acknowledged,
    :complementary_controls_defined,
    :sole_control,
    :state_table_defined,
    :connection_state_checked,
    :state_capacity_reviewed,
    :state_expiry_defined,
    :client_connection_terminated,
    :server_connection_terminated,
    :packet_drop_enforced,
    :virtual_circuit_defined,
    :client_authenticated,
    :application_proxy_software_used,
    :adapted_utilities_defined,
    :bidirectional_access_scoped,
    :origin_hidden,
    :intermediary_forwarding_defined,
    :dual_homed_host_defined,
    :session_history_recorded,
    :application_protocol_scoped,
    :layer7_filtering_defined,
    :application_inspection_defined,
    :subfunction_granularity_defined,
    :identity_exception_scoped,
    :inspection_bypass_acknowledged,
    :stateful_complement_defined,
    :replaces_stateful_firewall,
    :public_zone_defined,
    :self_protection_defined,
    :hardening_defined,
    :patching_current,
    :logging_defined,
    :network_firewall_complement_defined,
    :tamper_protection_defined,
    :inline_placement_defined,
    :blocking_enforced,
    :false_positive_tuning_defined,
    :monitor_before_block_defined,
    :failover_defined,
    :traffic_copy_defined,
    :visibility_complete,
    :switch_configuration_reviewed,
    :performance_assessed,
    :alert_routed,
    :operator_triage_defined,
    :active_response_defined,
    :passive_blocking_claimed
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

  @spec remote_access_versions() :: [atom()]
  def remote_access_versions, do: @remote_access_version

  @spec cleartext_services() :: [atom()]
  def cleartext_services, do: @cleartext_service

  @spec file_transfer_modes() :: [atom()]
  def file_transfer_modes, do: @file_transfer_mode

  @spec management_versions() :: [atom()]
  def management_versions, do: @management_version

  @spec management_modes() :: [atom()]
  def management_modes, do: @management_mode

  @spec industrial_auth_modes() :: [atom()]
  def industrial_auth_modes, do: @industrial_auth

  @spec storage_access_levels() :: [atom()]
  def storage_access_levels, do: @storage_access

  @spec storage_transports() :: [atom()]
  def storage_transports, do: @storage_transport

  @spec voice_endpoints() :: [atom()]
  def voice_endpoints, do: @voice_endpoint

  @spec voice_architecture_types() :: [atom()]
  def voice_architecture_types, do: @voice_architecture_type

  @spec voice_components() :: [atom()]
  def voice_components, do: @voice_component

  @spec signaling_protocols() :: [atom()]
  def signaling_protocols, do: @signaling_protocol

  @spec media_protocols() :: [atom()]
  def media_protocols, do: @media_protocol

  @spec conference_channels() :: [atom()]
  def conference_channels, do: @conference_channel

  @spec sharing_modes() :: [atom()]
  def sharing_modes, do: @sharing_mode

  @spec presence_states() :: [atom()]
  def presence_states, do: @presence_state

  @spec wireless_modes() :: [atom()]
  def wireless_modes, do: @wireless_mode

  @spec wireless_security_levels() :: [atom()]
  def wireless_security_levels, do: @wireless_security

  @spec network_zones() :: [atom()]
  def network_zones, do: @network_zone

  @spec network_scopes() :: [atom()]
  def network_scopes, do: @network_scope

  @spec transmission_methods() :: [atom()]
  def transmission_methods, do: @transmission_method

  @spec physical_topologies() :: [atom()]
  def physical_topologies, do: @physical_topology

  @spec logical_topologies() :: [atom()]
  def logical_topologies, do: @logical_topology

  @spec media_access_methods() :: [atom()]
  def media_access_methods, do: @media_access

  @spec switching_methods() :: [atom()]
  def switching_methods, do: @switching_method

  @spec virtual_circuit_types() :: [atom()]
  def virtual_circuit_types, do: @virtual_circuit_type

  @spec leased_line_types() :: [atom()]
  def leased_line_types, do: @leased_line_type

  @spec data_link_protocols() :: [atom()]
  def data_link_protocols, do: @data_link_protocol

  @spec data_link_modes() :: [atom()]
  def data_link_modes, do: @data_link_mode

  @spec dsl_types() :: [atom()]
  def dsl_types, do: @dsl_type

  @spec wireless_security_status(atom()) :: atom()
  def wireless_security_status(level) when level in [:wpa3, :wpa2_aes_ccmp], do: :preferred
  def wireless_security_status(:wpa_tkip), do: :interim
  def wireless_security_status(level) when level in [:wep, :open], do: :legacy
  def wireless_security_status(_level), do: nil

  @spec transmission_audience(atom()) :: atom()
  def transmission_audience(:unicast), do: :single_destination
  def transmission_audience(:multicast), do: :selected_group
  def transmission_audience(:broadcast), do: :whole_segment
  def transmission_audience(_method), do: nil

  @spec topology_link_count(atom(), integer()) :: non_neg_integer() | nil
  def topology_link_count(_topology, nodes) when not is_integer(nodes) or nodes < 2, do: nil
  def topology_link_count(:bus, _nodes), do: 1
  def topology_link_count(topology, nodes) when topology in [:tree, :star], do: nodes - 1
  def topology_link_count(:single_ring, nodes), do: nodes
  def topology_link_count(:dual_ring, nodes), do: 2 * nodes
  def topology_link_count(:full_mesh, nodes), do: div(nodes * (nodes - 1), 2)
  def topology_link_count(_topology, _nodes), do: nil

  @spec topology_failure_scope(atom(), atom()) :: atom() | nil
  def topology_failure_scope(:bus, element) when element in [:shared_medium, :link],
    do: :whole_segment

  def topology_failure_scope(:bus, :node), do: :single_node
  def topology_failure_scope(:tree, :link), do: :branch_segment

  def topology_failure_scope(:single_ring, element) when element in [:link, :node],
    do: :whole_ring

  def topology_failure_scope(:dual_ring, :link), do: :rerouted_path
  def topology_failure_scope(:star, :central_device), do: :whole_star

  def topology_failure_scope(:star, element) when element in [:link, :node],
    do: :single_endpoint

  def topology_failure_scope(:full_mesh, :link), do: :direct_path_only
  def topology_failure_scope(:partial_mesh, :link), do: :path_dependent
  def topology_failure_scope(_topology, _element), do: nil

  @spec media_access_collision_handling(atom()) :: atom() | nil
  def media_access_collision_handling(:csma_persistent), do: :immediate_retry
  def media_access_collision_handling(:csma_nonpersistent), do: :random_wait
  def media_access_collision_handling(:csma_cd), do: :detection_and_jam
  def media_access_collision_handling(:csma_ca), do: :avoidance
  def media_access_collision_handling(:polling), do: :scheduled_turns
  def media_access_collision_handling(_method), do: nil

  @spec leased_line_rate_mbps(atom()) :: float() | nil
  def leased_line_rate_mbps(:t1), do: 1.544
  def leased_line_rate_mbps(:t3), do: 44.736
  def leased_line_rate_mbps(:e1), do: 2.048
  def leased_line_rate_mbps(:e3), do: 34.368
  def leased_line_rate_mbps(_type), do: nil

  @spec dsl_symmetry(atom()) :: atom() | nil
  def dsl_symmetry(type) when type in [:adsl, :adsl2, :adsl2_plus, :vdsl, :vdsl2],
    do: :asymmetric

  def dsl_symmetry(type) when type in [:sdsl, :hdsl, :shdsl], do: :symmetric
  def dsl_symmetry(_type), do: nil

  @spec symmetric_dsl_max_rate_mbps(atom()) :: float() | nil
  def symmetric_dsl_max_rate_mbps(:sdsl), do: 1.544
  def symmetric_dsl_max_rate_mbps(:hdsl), do: 2.048
  def symmetric_dsl_max_rate_mbps(:shdsl), do: 5.696
  def symmetric_dsl_max_rate_mbps(_type), do: nil

  @spec wan_technologies() :: [atom()]
  def wan_technologies, do: @wan_technology

  @spec device_types() :: [atom()]
  def device_types, do: @device_type

  @spec switch_forwarding_modes() :: [atom()]
  def switch_forwarding_modes, do: @switch_forwarding

  @spec firewall_types() :: [atom()]
  def firewall_types, do: @firewall_type

  @spec filter_directions() :: [atom()]
  def filter_directions, do: @filter_direction

  @spec address_filter_bases() :: [atom()]
  def address_filter_bases, do: @address_filter_basis

  @spec bogon_ranges() :: [String.t()]
  def bogon_ranges, do: @bogon_range

  @spec proxy_firewall_types() :: [atom()]
  def proxy_firewall_types, do: @proxy_firewall_type

  @spec proxy_protocols() :: [atom()]
  def proxy_protocols, do: @proxy_protocol

  @spec intrusion_detection_methods() :: [atom()]
  def intrusion_detection_methods, do: @intrusion_detection_method

  @spec sensor_placements() :: [atom()]
  def sensor_placements, do: @sensor_placement

  @spec detection_modes() :: [atom()]
  def detection_modes, do: @detection_mode

  @spec firewall_layer_focus(atom()) :: atom() | nil
  def firewall_layer_focus(kind)
      when kind in [:packet_filtering_firewall, :stateful_inspection_firewall],
      do: :layer_3_4

  def firewall_layer_focus(:circuit_level_proxy_firewall), do: :session

  def firewall_layer_focus(kind)
      when kind in [:application_level_proxy_firewall, :next_generation_firewall],
      do: :layer_7

  def firewall_layer_focus(_kind), do: nil

  @spec cable_types() :: [atom()]
  def cable_types, do: @cable_type

  @spec cable_categories() :: [atom()]
  def cable_categories, do: @cable_category

  @spec signal_types() :: [atom()]
  def signal_types, do: @signal_type

  @spec communication_timing_modes() :: [atom()]
  def communication_timing_modes, do: @timing_mode

  @spec mac_formats() :: [atom()]
  def mac_formats, do: @mac_format

  @spec mac_address_bits(atom()) :: pos_integer() | nil
  def mac_address_bits(:eui48), do: 48
  def mac_address_bits(:eui64), do: 64
  def mac_address_bits(_format), do: nil

  @spec oui_bits() :: pos_integer()
  def oui_bits, do: 24

  @spec resolution_protocols() :: [atom()]
  def resolution_protocols, do: @resolution_protocol

  @spec address_resolution_direction(atom()) :: atom() | nil
  def address_resolution_direction(:arp), do: :network_to_hardware
  def address_resolution_direction(:rarp), do: :hardware_to_network
  def address_resolution_direction(_protocol), do: nil

  @spec routing_families() :: [atom()]
  def routing_families, do: @routing_family

  @spec routing_protocol_names() :: [atom()]
  def routing_protocol_names, do: @routing_protocol_name

  @spec routing_family_of(atom()) :: atom() | nil
  def routing_family_of(:rip), do: :distance_vector
  def routing_family_of(:ospf), do: :link_state
  def routing_family_of(:bgp), do: :exterior_gateway
  def routing_family_of(_protocol), do: nil

  @spec rip_max_hops() :: pos_integer()
  def rip_max_hops, do: 15

  @spec rip_unreachable_hops() :: pos_integer()
  def rip_unreachable_hops, do: 16

  @spec rip_update_seconds() :: pos_integer()
  def rip_update_seconds, do: 30

  @spec rip_metric() :: atom()
  def rip_metric, do: :hop_count

  @spec routing_convergence(atom()) :: atom() | nil
  def routing_convergence(:distance_vector), do: :slow
  def routing_convergence(:link_state), do: :fast
  def routing_convergence(:exterior_gateway), do: :policy_bound
  def routing_convergence(_family), do: nil

  @spec routing_topology_scope(atom()) :: atom() | nil
  def routing_topology_scope(:distance_vector), do: :neighbors_only
  def routing_topology_scope(:link_state), do: :whole_network
  def routing_topology_scope(:exterior_gateway), do: :between_autonomous_systems
  def routing_topology_scope(_family), do: nil

  @spec bgp_routing_types() :: [atom()]
  def bgp_routing_types, do: @bgp_routing_type

  @spec network_planes() :: [atom()]
  def network_planes, do: @network_plane

  @spec sdn_messages() :: [atom()]
  def sdn_messages, do: @sdn_message

  @spec remote_access_bases() :: [atom()]
  def remote_access_bases, do: @remote_access_basis

  @spec vpn_topologies() :: [atom()]
  def vpn_topologies, do: @vpn_topology

  @spec vpn_access_modes() :: [atom()]
  def vpn_access_modes, do: @vpn_access_mode

  @spec ipsec_headers() :: [atom()]
  def ipsec_headers, do: @ipsec_header

  @spec ipsec_services() :: [atom()]
  def ipsec_services, do: @ipsec_service

  @spec ipsec_header_services(atom()) :: [atom()]
  def ipsec_header_services(:authentication_header),
    do: [:integrity, :origin_authentication, :anti_replay]

  def ipsec_header_services(:encapsulating_security_payload),
    do: [:confidentiality, :integrity, :origin_authentication, :anti_replay]

  def ipsec_header_services(_header), do: []

  @spec ipsec_header_confidentiality(atom()) :: boolean() | nil
  def ipsec_header_confidentiality(:authentication_header), do: false
  def ipsec_header_confidentiality(:encapsulating_security_payload), do: true
  def ipsec_header_confidentiality(_header), do: nil

  @spec ipsec_modes() :: [atom()]
  def ipsec_modes, do: @mode

  @spec aaa_protocols() :: [atom()]
  def aaa_protocols, do: @aaa_protocol

  @spec aaa_functions() :: [atom()]
  def aaa_functions, do: @aaa_function

  @spec aaa_transport(atom()) :: atom() | nil
  def aaa_transport(:radius), do: :udp
  def aaa_transport(protocol) when protocol in [:tacacs, :tacacs_plus, :diameter], do: :tcp
  def aaa_transport(_protocol), do: nil

  @spec tacacs_messages() :: [atom()]
  def tacacs_messages, do: @tacacs_message

  @spec radius_messages() :: [atom()]
  def radius_messages, do: @radius_message

  @spec link_auth_methods() :: [atom()]
  def link_auth_methods, do: @link_auth_method

  @spec chap_steps() :: [atom()]
  def chap_steps do
    [
      :client_initiates,
      :server_challenges,
      :user_enters_password,
      :client_computes_response,
      :client_sends_response,
      :server_computes_expected,
      :identical_answers_grant,
      :reconfirmation_challenge
    ]
  end

  @spec serial_protocols() :: [atom()]
  def serial_protocols, do: @serial_protocol

  @spec tunnel_protocol_names() :: [atom()]
  def tunnel_protocol_names, do: @tunnel_protocol_name

  @spec tunnel_confidentiality(atom()) :: boolean() | nil
  def tunnel_confidentiality(:l2tp), do: false
  def tunnel_confidentiality(:pptp), do: false
  def tunnel_confidentiality(_protocol), do: nil

  @spec device_layer(atom()) :: atom() | nil
  def device_layer(device) when device in [:repeater, :hub, :modem, :csu_dsu], do: :physical
  def device_layer(device) when device in [:bridge, :switch], do: :data_link
  def device_layer(:router), do: :network
  def device_layer(:firewall), do: :perimeter
  def device_layer(_device), do: nil

  @spec asymmetric_dsl_max_rates(atom()) :: map() | nil
  def asymmetric_dsl_max_rates(:adsl2), do: %{download_mbps: 12, upload_mbps: 3.5}
  def asymmetric_dsl_max_rates(:adsl2_plus), do: %{download_mbps: 24, upload_mbps: 3.5}
  def asymmetric_dsl_max_rates(:vdsl3), do: %{download_mbps: 52, upload_mbps: 16}
  def asymmetric_dsl_max_rates(_type), do: nil

  @spec atm_cell_bytes() :: map()
  def atm_cell_bytes, do: %{payload: 48, header: 5, total: 53}

  @spec mpls_provides_encryption() :: boolean()
  def mpls_provides_encryption, do: false

  @spec vlan_broadcast_visible(atom()) :: boolean() | nil
  def vlan_broadcast_visible(:same_vlan), do: true
  def vlan_broadcast_visible(:different_vlan), do: false
  def vlan_broadcast_visible(_relation), do: nil

  @spec coaxial_impedance_ohms(atom()) :: pos_integer() | nil
  def coaxial_impedance_ohms(:digital), do: 50
  def coaxial_impedance_ohms(:analog), do: 75
  def coaxial_impedance_ohms(_signal), do: nil

  @spec cable_category_capacity_mbps(atom()) :: number() | nil
  def cable_category_capacity_mbps(:category_2), do: 4
  def cable_category_capacity_mbps(:category_3), do: 10
  def cable_category_capacity_mbps(:category_4), do: 16
  def cable_category_capacity_mbps(:category_5), do: 100

  def cable_category_capacity_mbps(category) when category in [:category_5e, :category_6],
    do: 1000

  def cable_category_capacity_mbps(_category), do: nil

  @spec signal_noise_immunity(atom()) :: atom() | nil
  def signal_noise_immunity(:digital), do: :high
  def signal_noise_immunity(:analog), do: :low
  def signal_noise_immunity(_signal), do: nil

  @spec storage_service_ports() :: %{atom() => pos_integer()}
  def storage_service_ports, do: %{block_storage: 3260}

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
  def udp_service_ports, do: %{dns: 53, ntp: 123, bootp: [67, 68], tftp: 69, snmp: 161}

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
      Map.get(record, :remote_access_version, :ssh_v2) in @remote_access_version and
      Map.get(record, :cleartext_service, :telnet) in @cleartext_service and
      Map.get(record, :file_transfer_mode, :passive) in @file_transfer_mode and
      Map.get(record, :management_version, :snmp_v3) in @management_version and
      Map.get(record, :management_mode, :polling) in @management_mode and
      Map.get(record, :industrial_auth, :pki) in @industrial_auth and
      Map.get(record, :storage_access, :file_level) in @storage_access and
      Map.get(record, :storage_transport, :dedicated_fabric) in @storage_transport and
      Map.get(record, :voice_endpoint, :ip_phone) in @voice_endpoint and
      Map.get(record, :voice_architecture_type, :closed_peer) in @voice_architecture_type and
      Map.get(record, :voice_component, :endpoint_device) in @voice_component and
      Map.get(record, :signaling_protocol, :sip) in @signaling_protocol and
      Map.get(record, :media_protocol, :srtp) in @media_protocol and
      Map.get(record, :conference_channel, :audio) in @conference_channel and
      Map.get(record, :sharing_mode, :view_only) in @sharing_mode and
      Map.get(record, :presence_state, :available) in @presence_state and
      Map.get(record, :wireless_mode, :managed) in @wireless_mode and
      Map.get(record, :wireless_security, :wpa3) in @wireless_security and
      Map.get(record, :network_zone, :intranet) in @network_zone and
      Map.get(record, :network_scope, :lan) in @network_scope and
      Map.get(record, :transmission_method, :unicast) in @transmission_method and
      Map.get(record, :physical_topology, :star) in @physical_topology and
      Map.get(record, :logical_topology, :ethernet) in @logical_topology and
      Map.get(record, :media_access, :csma_cd) in @media_access and
      Map.get(record, :switching_method, :packet) in @switching_method and
      Map.get(record, :virtual_circuit_type, :switched) in @virtual_circuit_type and
      Map.get(record, :leased_line_type, :t1) in @leased_line_type and
      Map.get(record, :data_link_protocol, :hdlc) in @data_link_protocol and
      Map.get(record, :data_link_mode, :asynchronous_balanced) in @data_link_mode and
      Map.get(record, :dsl_type, :vdsl2) in @dsl_type and
      Map.get(record, :wan_technology, :mpls) in @wan_technology and
      Map.get(record, :device_type, :switch) in @device_type and
      Map.get(record, :switch_forwarding, :store_and_forward) in @switch_forwarding and
      Map.get(record, :firewall_type, :stateful) in @firewall_type and
      Map.get(record, :cable_type, :fiber_optic) in @cable_type and
      Map.get(record, :cable_category, :category_6) in @cable_category and
      Map.get(record, :signal_type, :digital) in @signal_type and
      Map.get(record, :transmission_scheme, :baseband) in @transmission_scheme and
      Map.get(record, :edge_role, :dte) in @edge_role and
      Map.get(record, :timing_mode, :synchronous) in @timing_mode and
      Map.get(record, :mac_format, :eui48) in @mac_format and
      Map.get(record, :resolution_protocol, :arp) in @resolution_protocol and
      Map.get(record, :routing_family, :link_state) in @routing_family and
      Map.get(record, :routing_protocol_name, :ospf) in @routing_protocol_name and
      Map.get(record, :bgp_routing_type, :inter_autonomous) in @bgp_routing_type and
      Map.get(record, :network_plane, :control) in @network_plane and
      Map.get(record, :sdn_message, :get_stats) in @sdn_message and
      Map.get(record, :remote_access_basis, :authenticated_user) in @remote_access_basis and
      Map.get(record, :vpn_topology, :site_to_site) in @vpn_topology and
      Map.get(record, :vpn_access_mode, :client_to_site) in @vpn_access_mode and
      Map.get(record, :ipsec_header, :encapsulating_security_payload) in @ipsec_header and
      Map.get(record, :aaa_protocol, :radius) in @aaa_protocol and
      Map.get(record, :aaa_function, :authentication) in @aaa_function and
      Map.get(record, :tacacs_message, :start) in @tacacs_message and
      Map.get(record, :radius_message, :access_request) in @radius_message and
      Map.get(record, :link_auth_method, :chap) in @link_auth_method and
      Map.get(record, :serial_protocol, :ppp) in @serial_protocol and
      Map.get(record, :tunnel_protocol_name, :l2tp) in @tunnel_protocol_name and
      Map.get(record, :filter_direction, :inbound) in @filter_direction and
      Map.get(record, :address_filter_basis, :bogon_source) in @address_filter_basis and
      Map.get(record, :proxy_firewall_type, :application_level) in @proxy_firewall_type and
      Map.get(record, :proxy_protocol, :http) in @proxy_protocol and
      Map.get(record, :intrusion_detection_method, :signature) in @intrusion_detection_method and
      Map.get(record, :sensor_placement, :span_port) in @sensor_placement and
      Map.get(record, :detection_mode, :passive) in @detection_mode and
      is_integer(Map.get(record, :hop_count, 0)) and
      Map.get(record, :hop_count, 0) >= 0 and
      Map.get(record, :hop_count, 0) <= 255 and
      is_integer(Map.get(record, :update_interval_seconds, 30)) and
      Map.get(record, :update_interval_seconds, 30) > 0 and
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
      |> secure_remote_access_reasons(record)
      |> secure_email_reasons(record)
      |> secure_application_reasons(record)
      |> cleartext_protocol_reasons(record)
      |> network_management_reasons(record)
      |> multilayer_protocol_reasons(record)
      |> industrial_protocol_reasons(record)
      |> network_storage_reasons(record)
      |> voice_over_ip_reasons(record)
      |> telephony_exchange_reasons(record)
      |> multifunction_device_reasons(record)
      |> voice_architecture_reasons(record)
      |> voice_signaling_reasons(record)
      |> voice_media_reasons(record)
      |> unified_communication_reasons(record)
      |> web_conference_reasons(record)
      |> video_conference_reasons(record)
      |> instant_messaging_reasons(record)
      |> desktop_sharing_reasons(record)
      |> remote_assistance_reasons(record)
      |> presence_service_reasons(record)
      |> wireless_network_reasons(record)
      |> wireless_security_reasons(record)
      |> network_zone_reasons(record)
      |> network_scope_reasons(record)
      |> transmission_method_reasons(record)
      |> physical_topology_reasons(record)
      |> logical_topology_reasons(record)
      |> media_access_reasons(record)
      |> ethernet_segment_reasons(record)
      |> wan_switching_reasons(record)
      |> virtual_circuit_reasons(record)
      |> leased_line_reasons(record)
      |> data_link_protocol_reasons(record)
      |> isdn_access_reasons(record)
      |> digital_subscriber_line_reasons(record)
      |> asymmetric_dsl_reasons(record)
      |> cable_modem_reasons(record)
      |> legacy_packet_network_reasons(record)
      |> atm_network_reasons(record)
      |> mpls_network_reasons(record)
      |> wan_edge_reasons(record)
      |> network_device_reasons(record)
      |> repeater_reasons(record)
      |> hub_reasons(record)
      |> bridge_reasons(record)
      |> switch_reasons(record)
      |> vlan_reasons(record)
      |> router_reasons(record)
      |> firewall_reasons(record)
      |> coaxial_cable_reasons(record)
      |> twisted_pair_reasons(record)
      |> fiber_optic_cable_reasons(record)
      |> crossover_cable_reasons(record)
      |> cable_category_reasons(record)
      |> signal_reasons(record)
      |> communication_timing_reasons(record)
      |> interface_addressing_reasons(record)
      |> address_resolution_reasons(record)
      |> routing_protocol_reasons(record)
      |> distance_vector_routing_reasons(record)
      |> rip_routing_reasons(record)
      |> link_state_routing_reasons(record)
      |> border_gateway_routing_reasons(record)
      |> routing_comparison_reasons(record)
      |> software_defined_network_reasons(record)
      |> content_distribution_network_reasons(record)
      |> remote_access_channel_reasons(record)
      |> virtual_private_network_reasons(record)
      |> remote_access_mode_reasons(record)
      |> vpn_trust_boundary_reasons(record)
      |> ipsec_service_reasons(record)
      |> authentication_header_reasons(record)
      |> encapsulating_security_payload_reasons(record)
      |> ipsec_mode_reasons(record)
      |> remote_access_management_reasons(record)
      |> centralized_authentication_reasons(record)
      |> tacacs_service_reasons(record)
      |> radius_service_reasons(record)
      |> diameter_service_reasons(record)
      |> link_authentication_reasons(record)
      |> serial_link_protocol_reasons(record)
      |> tunneling_protocol_reasons(record)
      |> layer3_address_filtering_reasons(record)
      |> packet_filtering_firewall_reasons(record)
      |> stateful_inspection_firewall_reasons(record)
      |> proxy_firewall_reasons(record)
      |> circuit_level_proxy_firewall_reasons(record)
      |> application_level_proxy_firewall_reasons(record)
      |> next_generation_firewall_reasons(record)
      |> bastion_host_reasons(record)
      |> host_based_firewall_reasons(record)
      |> intrusion_prevention_system_reasons(record)
      |> intrusion_detection_system_reasons(record)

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

  defp status(%{kind: :secure_remote_access, remote_access_version: :ssh_v2}), do: :preferred
  defp status(%{kind: :secure_remote_access, remote_access_version: :ssh_v1}), do: :legacy
  defp status(%{kind: :network_management, management_version: :snmp_v3}), do: :preferred

  defp status(%{kind: :network_management, management_version: version})
       when version in [:snmp_v1, :snmp_v2c],
       do: :legacy

  defp status(%{kind: :industrial_protocol, industrial_auth: :pki}), do: :preferred
  defp status(%{kind: :industrial_protocol, industrial_auth: :preshared_key}), do: :legacy
  defp status(%{kind: :cleartext_protocol}), do: :legacy
  defp status(%{kind: :voice_signaling, signaling_protocol: :sip}), do: :preferred
  defp status(%{kind: :voice_media, media_protocol: :srtp}), do: :preferred
  defp status(%{kind: :voice_media, media_protocol: :rtp}), do: :legacy

  defp status(%{kind: :wireless_security, wireless_security: level})
       when level in [:wpa3, :wpa2_aes_ccmp],
       do: :preferred

  defp status(%{kind: :wireless_security, wireless_security: level})
       when level in [:wep, :open],
       do: :legacy

  defp status(%{kind: :physical_topology, physical_topology: :full_mesh}), do: :preferred

  defp status(%{kind: :physical_topology, physical_topology: topology})
       when topology in [:bus, :tree, :single_ring],
       do: :legacy

  defp status(%{kind: :logical_topology, logical_topology: :ethernet}), do: :preferred

  defp status(%{kind: :logical_topology, logical_topology: topology})
       when topology in [:atm, :isdn, :x25],
       do: :legacy

  defp status(%{kind: :media_access, media_access: :csma_ca}), do: :preferred
  defp status(%{kind: :wan_switching, switching_method: :packet}), do: :preferred
  defp status(%{kind: :data_link_protocol, data_link_protocol: :hdlc}), do: :preferred
  defp status(%{kind: :data_link_protocol, data_link_protocol: :sdlc}), do: :legacy
  defp status(%{kind: :isdn_access}), do: :legacy
  defp status(%{kind: :digital_subscriber_line, dsl_type: :vdsl2}), do: :preferred

  defp status(%{kind: :digital_subscriber_line, dsl_type: type})
       when type in [:sdsl, :hdsl],
       do: :legacy

  defp status(%{kind: kind})
       when kind in [:legacy_packet_network, :repeater, :hub, :bridge],
       do: :legacy

  defp status(%{kind: :switch, switch_forwarding: :store_and_forward}), do: :preferred
  defp status(%{kind: :firewall, firewall_type: :next_generation}), do: :preferred
  defp status(%{kind: :firewall, firewall_type: :packet_filtering}), do: :legacy
  defp status(%{kind: :packet_filtering_firewall}), do: :legacy

  defp status(%{kind: kind})
       when kind in [:application_level_proxy_firewall, :next_generation_firewall],
       do: :preferred

  defp status(%{kind: :fiber_optic_cable}), do: :preferred
  defp status(%{kind: :signal, signal_type: :digital}), do: :preferred
  defp status(%{kind: :signal, signal_type: :analog}), do: :legacy

  defp status(%{kind: :cable_category, cable_category: category})
       when category in [:category_1, :category_2],
       do: :legacy

  defp status(%{kind: :communication_timing, timing_mode: :synchronous}), do: :preferred
  defp status(%{kind: :communication_timing, timing_mode: :asynchronous}), do: :legacy
  defp status(%{kind: :address_resolution, resolution_protocol: :rarp}), do: :legacy
  defp status(%{kind: :routing_protocol, routing_family: :link_state}), do: :preferred
  defp status(%{kind: :routing_protocol, routing_family: :distance_vector}), do: :legacy
  defp status(%{kind: :rip_routing}), do: :legacy
  defp status(%{kind: :link_state_routing}), do: :preferred

  defp status(%{kind: :remote_access_channel, remote_access_basis: :restricted_address}),
    do: :legacy

  defp status(%{kind: :virtual_private_network} = record) do
    if flag(record, :tunnel_encryption_enabled) and
         flag(record, :tunnel_endpoints_authenticated),
       do: :preferred,
       else: :standard
  end

  defp status(%{kind: :link_authentication, link_auth_method: :chap}), do: :preferred
  defp status(%{kind: :link_authentication, link_auth_method: :pap}), do: :legacy
  defp status(%{kind: :serial_link_protocol, serial_protocol: :slip}), do: :legacy
  defp status(%{kind: :serial_link_protocol, serial_protocol: :ppp}), do: :preferred
  defp status(%{kind: :tunneling_protocol, tunnel_protocol_name: :pptp}), do: :legacy

  defp status(%{kind: :centralized_authentication, aaa_protocol: protocol})
       when protocol in [:diameter, :tacacs_plus],
       do: :preferred

  defp status(%{kind: :authentication_header}), do: :standard

  defp status(%{kind: :encapsulating_security_payload} = record) do
    if flag(record, :payload_encrypted), do: :preferred, else: :standard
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

  defp secure_remote_access_reasons(reasons, %{kind: :secure_remote_access} = record) do
    version = Map.get(record, :remote_access_version, :ssh_v2)

    reasons
    |> add_if(version == :ssh_v1, :remote_access_version_legacy)
    |> add_unless(flag(record, :peer_authenticated), :remote_peer_unauthenticated)
    |> add_unless(flag(record, :key_authentication_defined), :remote_key_auth_undefined)
    |> add_unless(flag(record, :host_identity_verified), :remote_host_identity_unverified)
    |> add_unless(flag(record, :encryption_enabled), :remote_traffic_unencrypted)
    |> add_unless(flag(record, :integrity_protected), :remote_integrity_unprotected)
    |> add_unless(flag(record, :cipher_choice_reviewed), :remote_cipher_unreviewed)
    |> add_unless(flag(record, :compression_reviewed), :remote_compression_unreviewed)
  end

  defp secure_remote_access_reasons(reasons, _record), do: reasons

  defp secure_email_reasons(reasons, %{kind: :secure_email} = record) do
    reasons
    |> add_unless(flag(record, :message_signed), :mail_unsigned)
    |> add_unless(flag(record, :message_encrypted), :mail_unencrypted)
    |> add_unless(flag(record, :endpoint_support_defined), :mail_endpoint_support_undefined)
    |> add_unless(flag(record, :server_transit_preserved), :mail_transit_not_preserved)
    |> add_unless(flag(record, :sender_certificate_validated), :mail_certificate_unvalidated)
  end

  defp secure_email_reasons(reasons, _record), do: reasons

  defp secure_application_reasons(reasons, %{kind: :secure_application} = record) do
    reasons
    |> add_unless(flag(record, :application_support_coded), :application_support_uncoded)
    |> add_unless(flag(record, :pki_enrollment_defined), :application_pki_unenrolled)
    |> add_unless(
      flag(record, :backward_compatibility_reviewed),
      :application_compatibility_unreviewed
    )
    |> add_unless(
      flag(record, :protection_above_transport_defined),
      :application_protection_layer_undefined
    )
    |> add_unless(flag(record, :encryption_enabled), :application_traffic_unencrypted)
    |> add_unless(flag(record, :integrity_protected), :application_integrity_unprotected)
  end

  defp secure_application_reasons(reasons, _record), do: reasons

  defp cleartext_protocol_reasons(reasons, %{kind: :cleartext_protocol} = record) do
    service = Map.get(record, :cleartext_service, :telnet)
    mode = Map.get(record, :file_transfer_mode, :passive)

    reasons
    |> add_if(flag(record, :cleartext_credentials_exposed), :cleartext_credentials_exposed)
    |> add_if(
      service == :tftp or flag(record, :unauthenticated_transfer),
      :unauthenticated_file_transfer
    )
    |> add_if(service == :ftp and mode == :active, :active_data_channel_reversed)
    |> add_unless(
      flag(record, :data_channel_direction_defined),
      :data_channel_direction_undefined
    )
    |> add_unless(flag(record, :firewall_path_reviewed), :cleartext_firewall_path_unreviewed)
    |> add_unless(flag(record, :replacement_defined), :cleartext_replacement_undefined)
    |> add_unless(flag(record, :network_segmented), :cleartext_service_unsegmented)
  end

  defp cleartext_protocol_reasons(reasons, _record), do: reasons

  defp network_management_reasons(reasons, %{kind: :network_management} = record) do
    version = Map.get(record, :management_version, :snmp_v3)

    reasons
    |> add_if(version in [:snmp_v1, :snmp_v2c], :management_version_legacy)
    |> add_if(flag(record, :default_community_present), :default_management_community)
    |> add_unless(flag(record, :polling_defined), :management_polling_undefined)
    |> add_unless(flag(record, :trap_defined), :management_trap_undefined)
    |> add_unless(flag(record, :read_community_scoped), :management_read_unscoped)
    |> add_unless(flag(record, :write_community_scoped), :management_write_unscoped)
    |> add_unless(flag(record, :management_auth_defined), :management_auth_undefined)
    |> add_unless(flag(record, :encryption_enabled), :management_traffic_unencrypted)
    |> add_unless(flag(record, :integrity_protected), :management_integrity_unprotected)
  end

  defp network_management_reasons(reasons, _record), do: reasons

  defp multilayer_protocol_reasons(reasons, %{kind: :multilayer_protocol} = record) do
    reasons
    |> add_unless(flag(record, :layers_spanned_defined), :layers_spanned_undefined)
    |> add_unless(flag(record, :single_layer_not_forced), :protocol_forced_single_layer)
    |> add_unless(flag(record, :cross_layer_controls_defined), :cross_layer_controls_undefined)
  end

  defp multilayer_protocol_reasons(reasons, _record), do: reasons

  defp industrial_protocol_reasons(reasons, %{kind: :industrial_protocol} = record) do
    auth = Map.get(record, :industrial_auth, :pki)

    reasons
    |> add_if(auth == :preshared_key, :industrial_auth_legacy)
    |> add_unless(
      flag(record, :vendor_interoperability_defined),
      :industrial_interoperability_undefined
    )
    |> add_unless(
      flag(record, :control_commands_authenticated),
      :industrial_commands_unauthenticated
    )
    |> add_unless(flag(record, :key_mode_reviewed), :industrial_key_mode_unreviewed)
    |> add_unless(flag(record, :network_segmented), :industrial_network_unsegmented)
    |> add_unless(flag(record, :peer_authenticated), :industrial_peer_unauthenticated)
    |> add_unless(flag(record, :encryption_enabled), :industrial_traffic_unencrypted)
    |> add_unless(flag(record, :integrity_protected), :industrial_integrity_unprotected)
  end

  defp industrial_protocol_reasons(reasons, _record), do: reasons

  defp network_storage_reasons(reasons, %{kind: :network_storage} = record) do
    transport = Map.get(record, :storage_transport, :dedicated_fabric)

    reasons
    |> add_unless(flag(record, :access_level_defined), :storage_access_level_undefined)
    |> add_unless(flag(record, :fabric_segmented), :storage_fabric_unsegmented)
    |> add_unless(flag(record, :redundancy_defined), :storage_redundancy_undefined)
    |> add_unless(
      flag(record, :logical_unit_access_controlled),
      :logical_unit_uncontrolled
    )
    |> add_unless(flag(record, :routability_reviewed), :storage_routability_unreviewed)
    |> add_if(
      transport == :dedicated_fabric and not flag(record, :dedicated_switching_defined),
      :storage_switching_undefined
    )
    |> add_if(
      transport == :tcp_ip and not flag(record, :storage_port_expected),
      :storage_port_unexpected
    )
  end

  defp network_storage_reasons(reasons, _record), do: reasons

  defp voice_over_ip_reasons(reasons, %{kind: :voice_over_ip} = record) do
    reasons
    |> add_unless(flag(record, :endpoint_inventoried), :voice_endpoint_uninventoried)
    |> add_unless(flag(record, :convergence_reviewed), :voice_convergence_unreviewed)
    |> add_unless(flag(record, :private_link_defined), :voice_private_link_undefined)
    |> add_unless(flag(record, :fallback_line_defined), :voice_fallback_undefined)
    |> add_unless(flag(record, :quality_monitored), :voice_quality_unmonitored)
    |> add_unless(flag(record, :codec_reviewed), :voice_codec_unreviewed)
  end

  defp voice_over_ip_reasons(reasons, _record), do: reasons

  defp telephony_exchange_reasons(reasons, %{kind: :telephony_exchange} = record) do
    reasons
    |> add_if(flag(record, :default_password_present), :exchange_default_password)
    |> add_unless(
      flag(record, :remote_maintenance_protected),
      :exchange_remote_maintenance_unprotected
    )
    |> add_unless(flag(record, :toll_abuse_monitored), :exchange_toll_abuse_unmonitored)
    |> add_unless(flag(record, :voicemail_access_protected), :voicemail_access_unprotected)
    |> add_unless(flag(record, :internal_pivot_blocked), :exchange_internal_pivot_open)
  end

  defp telephony_exchange_reasons(reasons, _record), do: reasons

  defp multifunction_device_reasons(reasons, %{kind: :multifunction_device} = record) do
    reasons
    |> add_if(flag(record, :abandoned_document_exposed), :abandoned_document_exposed)
    |> add_unless(flag(record, :endpoint_inventoried), :multifunction_uninventoried)
    |> add_unless(flag(record, :function_separation_defined), :function_separation_undefined)
    |> add_unless(flag(record, :document_retrieval_enforced), :document_retrieval_unenforced)
    |> add_unless(flag(record, :network_bridge_blocked), :multifunction_bridge_open)
  end

  defp multifunction_device_reasons(reasons, _record), do: reasons

  defp voice_architecture_reasons(reasons, %{kind: :voice_architecture} = record) do
    reasons
    |> add_unless(flag(record, :deployment_model_defined), :voice_deployment_undefined)
    |> add_unless(flag(record, :component_roles_defined), :voice_component_roles_undefined)
    |> add_unless(flag(record, :consolidation_risk_reviewed), :voice_consolidation_unreviewed)
    |> add_unless(flag(record, :signaling_path_monitored), :voice_signaling_unmonitored)
    |> add_unless(flag(record, :media_path_monitored), :voice_media_unmonitored)
    |> add_unless(
      flag(record, :provider_interconnect_reviewed),
      :voice_provider_interconnect_unreviewed
    )
    |> add_unless(flag(record, :endpoint_identity_verified), :voice_endpoint_identity_weak)
  end

  defp voice_architecture_reasons(reasons, _record), do: reasons

  defp voice_signaling_reasons(reasons, %{kind: :voice_signaling} = record) do
    reasons
    |> add_unless(flag(record, :signaling_authenticated), :signaling_unauthenticated)
    |> add_unless(flag(record, :signaling_encrypted), :signaling_unencrypted)
    |> add_unless(flag(record, :call_setup_defined), :call_setup_undefined)
    |> add_unless(flag(record, :call_teardown_defined), :call_teardown_undefined)
    |> add_unless(flag(record, :user_location_defined), :user_location_undefined)
  end

  defp voice_signaling_reasons(reasons, _record), do: reasons

  defp voice_media_reasons(reasons, %{kind: :voice_media} = record) do
    protocol = Map.get(record, :media_protocol, :srtp)

    reasons
    |> add_if(protocol == :rtp, :media_protocol_cleartext)
    |> add_unless(flag(record, :media_encrypted), :media_unencrypted)
    |> add_unless(flag(record, :media_integrity_protected), :media_integrity_unprotected)
    |> add_unless(flag(record, :jitter_buffer_defined), :jitter_buffer_undefined)
    |> add_unless(flag(record, :packet_loss_monitored), :packet_loss_unmonitored)
  end

  defp voice_media_reasons(reasons, _record), do: reasons

  defp unified_communication_reasons(reasons, %{kind: :unified_communication} = record) do
    reasons
    |> add_unless(flag(record, :participant_identity_verified), :participant_identity_unverified)
    |> add_unless(flag(record, :conference_access_controlled), :unified_access_uncontrolled)
    |> add_unless(flag(record, :chat_retention_defined), :unified_retention_undefined)
    |> add_unless(flag(record, :screen_share_scoped), :unified_sharing_unscoped)
    |> add_unless(flag(record, :presence_visibility_scoped), :unified_presence_unscoped)
  end

  defp unified_communication_reasons(reasons, _record), do: reasons

  defp web_conference_reasons(reasons, %{kind: :web_conference} = record) do
    reasons
    |> add_unless(flag(record, :conference_access_controlled), :conference_uncontrolled)
    |> add_unless(
      flag(record, :participant_identity_verified),
      :conference_participant_unverified
    )
    |> add_unless(flag(record, :recording_notice_defined), :recording_notice_absent)
    |> add_unless(flag(record, :chat_retention_defined), :conference_chat_unretained)
    |> add_unless(flag(record, :screen_share_scoped), :conference_share_unscoped)
  end

  defp web_conference_reasons(reasons, _record), do: reasons

  defp video_conference_reasons(reasons, %{kind: :video_conference} = record) do
    reasons
    |> add_unless(flag(record, :conference_access_controlled), :video_conference_uncontrolled)
    |> add_unless(flag(record, :participant_identity_verified), :video_participant_unverified)
    |> add_unless(flag(record, :media_encrypted), :video_media_unencrypted)
    |> add_unless(flag(record, :recording_notice_defined), :video_recording_notice_absent)
    |> add_unless(flag(record, :packet_loss_monitored), :video_quality_unmonitored)
  end

  defp video_conference_reasons(reasons, _record), do: reasons

  defp instant_messaging_reasons(reasons, %{kind: :instant_messaging} = record) do
    reasons
    |> add_unless(flag(record, :messaging_encrypted), :messaging_unencrypted)
    |> add_unless(flag(record, :participant_identity_verified), :messaging_identity_unverified)
    |> add_unless(flag(record, :messaging_retention_defined), :messaging_retention_undefined)
    |> add_unless(flag(record, :file_transfer_scanned), :messaging_file_unscanned)
    |> add_unless(flag(record, :presence_visibility_scoped), :messaging_presence_unscoped)
  end

  defp instant_messaging_reasons(reasons, _record), do: reasons

  defp desktop_sharing_reasons(reasons, %{kind: :desktop_sharing} = record) do
    mode = Map.get(record, :sharing_mode, :view_only)

    reasons
    |> add_unless(flag(record, :desktop_share_approved), :desktop_share_unapproved)
    |> add_unless(flag(record, :operator_identity_verified), :desktop_operator_unverified)
    |> add_if(mode == :full_control, :desktop_full_control_granted)
    |> add_unless(flag(record, :screen_share_scoped), :desktop_share_unscoped)
    |> add_unless(flag(record, :session_timeout_defined), :desktop_session_unbounded)
  end

  defp desktop_sharing_reasons(reasons, _record), do: reasons

  defp remote_assistance_reasons(reasons, %{kind: :remote_assistance} = record) do
    reasons
    |> add_unless(flag(record, :remote_assistance_approved), :remote_assistance_unapproved)
    |> add_unless(flag(record, :operator_identity_verified), :assistance_operator_unverified)
    |> add_unless(flag(record, :session_timeout_defined), :assistance_session_unbounded)
    |> add_unless(flag(record, :recording_notice_defined), :assistance_notice_absent)
    |> add_unless(flag(record, :screen_share_scoped), :assistance_scope_undefined)
  end

  defp remote_assistance_reasons(reasons, _record), do: reasons

  defp presence_service_reasons(reasons, %{kind: :presence_service} = record) do
    reasons
    |> add_unless(flag(record, :presence_visibility_scoped), :presence_visibility_unscoped)
    |> add_unless(flag(record, :presence_location_minimized), :presence_location_exposed)
    |> add_unless(flag(record, :participant_identity_verified), :presence_identity_unverified)
  end

  defp presence_service_reasons(reasons, _record), do: reasons

  defp wireless_network_reasons(reasons, %{kind: :wireless_network} = record) do
    mode = Map.get(record, :wireless_mode, :managed)

    reasons
    |> add_if(mode == :ad_hoc, :wireless_ad_hoc_unmanaged)
    |> add_unless(flag(record, :wireless_inventory_defined), :wireless_inventory_absent)
    |> add_unless(flag(record, :rogue_access_point_monitored), :rogue_access_point_unmonitored)
    |> add_unless(flag(record, :wireless_segmented), :wireless_network_unsegmented)
    |> add_unless(flag(record, :procurement_standard_defined), :wireless_procurement_undefined)
  end

  defp wireless_network_reasons(reasons, _record), do: reasons

  defp wireless_security_reasons(reasons, %{kind: :wireless_security} = record) do
    level = Map.get(record, :wireless_security, :wpa3)

    reasons
    |> add_if(level in [:wep, :wpa_tkip], :wireless_encryption_weak)
    |> add_if(level == :open, :wireless_open)
    |> add_unless(flag(record, :peer_authenticated), :wireless_peer_unauthenticated)
    |> add_unless(flag(record, :fresh_keys), :wireless_keys_stale)
    |> add_unless(flag(record, :procurement_standard_defined), :wireless_standard_unenforced)
  end

  defp wireless_security_reasons(reasons, _record), do: reasons

  defp network_zone_reasons(reasons, %{kind: :network_zone} = record) do
    zone = Map.get(record, :network_zone, :intranet)

    reasons
    |> add_if(
      zone == :extranet and not flag(record, :partner_access_scoped),
      :extranet_partner_unscoped
    )
    |> add_if(
      zone == :extranet and not flag(record, :partner_access_expires),
      :extranet_access_unexpiring
    )
    |> add_if(
      zone == :intranet and not flag(record, :public_exposure_monitored),
      :intranet_exposure_unmonitored
    )
    |> add_if(
      zone == :internet and not flag(record, :network_segmented),
      :internet_boundary_unsegmented
    )
  end

  defp network_zone_reasons(reasons, _record), do: reasons

  defp network_scope_reasons(reasons, %{kind: :network_scope} = record) do
    scope = Map.get(record, :network_scope, :lan)

    reasons
    |> add_unless(flag(record, :scope_owner_defined), :network_scope_unowned)
    |> add_if(
      scope in [:wan, :gan] and not flag(record, :encryption_enabled),
      :wide_scope_unencrypted
    )
    |> add_if(
      scope in [:can, :man] and not flag(record, :network_segmented),
      :campus_scope_unsegmented
    )
    |> add_unless(flag(record, :quality_monitored), :network_scope_unmonitored)
  end

  defp network_scope_reasons(reasons, _record), do: reasons

  defp transmission_method_reasons(reasons, %{kind: :transmission_method} = record) do
    method = Map.get(record, :transmission_method, :unicast)

    reasons
    |> add_unless(flag(record, :transmission_audience_scoped), :transmission_audience_unscoped)
    |> add_if(
      method == :broadcast and not flag(record, :broadcast_rate_limited),
      :broadcast_rate_unlimited
    )
    |> add_if(
      method == :multicast and not flag(record, :multicast_group_scoped),
      :multicast_group_unscoped
    )
    |> add_if(
      method == :unicast and not flag(record, :destination_address_present),
      :unicast_destination_absent
    )
  end

  defp transmission_method_reasons(reasons, _record), do: reasons

  defp physical_topology_reasons(reasons, %{kind: :physical_topology} = record) do
    topology = Map.get(record, :physical_topology, :star)

    reasons
    |> add_unless(flag(record, :topology_inventoried), :topology_uninventoried)
    |> add_unless(flag(record, :failure_impact_defined), :topology_failure_impact_undefined)
    |> add_if(
      topology in [:bus, :tree, :single_ring] and not flag(record, :redundant_path_defined),
      :shared_path_without_redundancy
    )
    |> add_if(
      topology == :dual_ring and not flag(record, :redundant_path_defined),
      :dual_ring_path_unproven
    )
    |> add_if(
      topology == :star and not flag(record, :central_device_redundant),
      :star_central_device_single_point
    )
    |> add_if(
      topology == :star and not flag(record, :traffic_isolation_defined),
      :star_traffic_not_isolated
    )
    |> add_if(
      topology in [:full_mesh, :partial_mesh] and not flag(record, :expansion_cost_reviewed),
      :mesh_expansion_cost_unreviewed
    )
  end

  defp physical_topology_reasons(reasons, _record), do: reasons

  defp logical_topology_reasons(reasons, %{kind: :logical_topology} = record) do
    topology = Map.get(record, :logical_topology, :ethernet)

    reasons
    |> add_unless(flag(record, :logical_rules_defined), :logical_rules_undefined)
    |> add_unless(flag(record, :physical_logical_mapped), :physical_logical_unmapped)
    |> add_if(
      topology in [:atm, :isdn, :x25] and not flag(record, :legacy_protocol_reviewed),
      :legacy_logical_protocol_unreviewed
    )
  end

  defp logical_topology_reasons(reasons, _record), do: reasons

  defp media_access_reasons(reasons, %{kind: :media_access} = record) do
    method = Map.get(record, :media_access, :csma_cd)

    reasons
    |> add_if(
      method != :polling and not flag(record, :carrier_sense_defined),
      :carrier_sense_undefined
    )
    |> add_unless(flag(record, :collision_handling_defined), :collision_handling_undefined)
    |> add_if(
      method == :csma_cd and not flag(record, :jam_signal_defined),
      :collision_jam_undefined
    )
    |> add_if(
      method in [:csma_cd, :csma_nonpersistent] and not flag(record, :random_backoff_defined),
      :collision_backoff_undefined
    )
    |> add_if(
      method == :csma_persistent and not flag(record, :acknowledgement_checked),
      :persistent_retry_unacknowledged
    )
    |> add_if(
      method == :csma_ca and not flag(record, :medium_availability_checked),
      :collision_avoidance_unchecked
    )
    |> add_if(
      method == :polling and not flag(record, :polling_schedule_defined),
      :polling_schedule_undefined
    )
    |> add_if(
      method == :polling and not flag(record, :polling_priority_defined),
      :polling_priority_undefined
    )
  end

  defp media_access_reasons(reasons, _record), do: reasons

  defp ethernet_segment_reasons(reasons, %{kind: :ethernet_segment} = record) do
    reasons
    |> add_unless(flag(record, :collision_domain_scoped), :collision_domain_unscoped)
    |> add_unless(flag(record, :single_transmitter_enforced), :ethernet_transmitter_uncontrolled)
    |> add_unless(flag(record, :shared_media_acknowledged), :shared_media_unacknowledged)
    |> add_unless(flag(record, :switch_isolation_defined), :ethernet_traffic_not_isolated)
  end

  defp ethernet_segment_reasons(reasons, _record), do: reasons

  defp wan_switching_reasons(reasons, %{kind: :wan_switching} = record) do
    method = Map.get(record, :switching_method, :packet)

    reasons
    |> add_unless(flag(record, :encryption_enabled), :wan_traffic_unencrypted)
    |> add_if(
      method == :circuit and not flag(record, :dedicated_circuit_justified),
      :dedicated_circuit_unjustified
    )
    |> add_if(
      method == :circuit and not flag(record, :constant_connection_justified),
      :constant_connection_unjustified
    )
    |> add_if(
      method == :packet and not flag(record, :packet_sequence_tracked),
      :packet_sequence_untracked
    )
    |> add_if(
      method == :packet and not flag(record, :reassembly_defined),
      :packet_reassembly_undefined
    )
    |> add_if(
      method == :packet and not flag(record, :alternate_path_defined),
      :packet_alternate_path_undefined
    )
  end

  defp wan_switching_reasons(reasons, _record), do: reasons

  defp virtual_circuit_reasons(reasons, %{kind: :virtual_circuit} = record) do
    type = Map.get(record, :virtual_circuit_type, :switched)

    reasons
    |> add_unless(flag(record, :virtual_path_defined), :virtual_path_undefined)
    |> add_unless(flag(record, :session_duration_defined), :virtual_circuit_duration_undefined)
    |> add_if(
      type == :permanent and not flag(record, :setup_overhead_reviewed),
      :permanent_circuit_overhead_unreviewed
    )
    |> add_if(
      type == :switched and not flag(record, :circuit_teardown_defined),
      :switched_circuit_teardown_undefined
    )
    |> add_unless(flag(record, :encryption_enabled), :virtual_circuit_unencrypted)
  end

  defp virtual_circuit_reasons(reasons, _record), do: reasons

  defp leased_line_reasons(reasons, %{kind: :leased_line} = record) do
    reasons
    |> add_unless(flag(record, :dedicated_capacity_justified), :leased_capacity_unjustified)
    |> add_unless(flag(record, :line_rate_verified), :leased_rate_unverified)
    |> add_unless(flag(record, :provider_sla_defined), :leased_sla_undefined)
    |> add_unless(flag(record, :encryption_enabled), :leased_line_unencrypted)
  end

  defp leased_line_reasons(reasons, _record), do: reasons

  defp data_link_protocol_reasons(reasons, %{kind: :data_link_protocol} = record) do
    protocol = Map.get(record, :data_link_protocol, :hdlc)
    mode = Map.get(record, :data_link_mode, :asynchronous_balanced)

    reasons
    |> add_if(protocol == :sdlc and mode != :normal_response, :sdlc_mode_unsupported)
    |> add_unless(flag(record, :flow_control_defined), :data_link_flow_uncontrolled)
    |> add_unless(flag(record, :error_correction_defined), :data_link_errors_uncorrected)
    |> add_if(
      mode in [:normal_response, :asynchronous_response] and
        not flag(record, :primary_station_defined),
      :primary_station_undefined
    )
    |> add_unless(flag(record, :synchronous_link_defined), :synchronous_link_undefined)
    |> add_unless(flag(record, :station_roles_defined), :station_roles_undefined)
  end

  defp data_link_protocol_reasons(reasons, _record), do: reasons

  defp isdn_access_reasons(reasons, %{kind: :isdn_access} = record) do
    reasons
    |> add_unless(flag(record, :cost_reviewed), :isdn_cost_unreviewed)
    |> add_unless(flag(record, :speed_requirement_met), :isdn_speed_unproven)
    |> add_unless(flag(record, :replacement_defined), :isdn_replacement_undefined)
    |> add_unless(flag(record, :encryption_enabled), :isdn_traffic_unencrypted)
  end

  defp isdn_access_reasons(reasons, _record), do: reasons

  defp digital_subscriber_line_reasons(reasons, %{kind: :digital_subscriber_line} = record) do
    reasons
    |> add_unless(flag(record, :loop_length_reviewed), :dsl_loop_length_unreviewed)
    |> add_unless(flag(record, :symmetry_fit_defined), :dsl_symmetry_unfit)
    |> add_unless(flag(record, :line_rate_verified), :dsl_rate_unverified)
    |> add_unless(
      flag(record, :provider_equipment_secured),
      :dsl_provider_equipment_unsecured
    )
    |> add_unless(flag(record, :encryption_enabled), :dsl_traffic_unencrypted)
  end

  defp digital_subscriber_line_reasons(reasons, _record), do: reasons

  defp asymmetric_dsl_reasons(reasons, %{kind: :asymmetric_dsl} = record) do
    reasons
    |> add_unless(flag(record, :distance_to_provider_reviewed), :dsl_distance_unreviewed)
    |> add_unless(flag(record, :download_upload_fit_defined), :dsl_asymmetry_unfit)
    |> add_unless(flag(record, :line_rate_verified), :dsl_rate_unverified)
    |> add_unless(flag(record, :encryption_enabled), :asymmetric_dsl_unencrypted)
  end

  defp asymmetric_dsl_reasons(reasons, _record), do: reasons

  defp cable_modem_reasons(reasons, %{kind: :cable_modem} = record) do
    reasons
    |> add_unless(flag(record, :shared_medium_acknowledged), :shared_cable_unacknowledged)
    |> add_unless(flag(record, :concurrent_load_reviewed), :cable_load_unreviewed)
    |> add_unless(flag(record, :operating_range_reviewed), :cable_range_unreviewed)
    |> add_unless(flag(record, :encryption_enabled), :shared_cable_unencrypted)
  end

  defp cable_modem_reasons(reasons, _record), do: reasons

  defp legacy_packet_network_reasons(reasons, %{kind: :legacy_packet_network} = record) do
    reasons
    |> add_unless(flag(record, :legacy_protocol_reviewed), :legacy_packet_unreviewed)
    |> add_unless(flag(record, :overhead_reviewed), :legacy_packet_overhead_unreviewed)
    |> add_unless(flag(record, :replacement_defined), :legacy_packet_replacement_undefined)
    |> add_unless(flag(record, :encryption_enabled), :legacy_packet_unencrypted)
  end

  defp legacy_packet_network_reasons(reasons, _record), do: reasons

  defp atm_network_reasons(reasons, %{kind: :atm_network} = record) do
    reasons
    |> add_unless(flag(record, :virtual_path_defined), :atm_virtual_circuit_undefined)
    |> add_unless(flag(record, :quality_of_service_defined), :atm_quality_undefined)
    |> add_unless(flag(record, :overhead_reviewed), :atm_overhead_unreviewed)
    |> add_unless(flag(record, :circuit_teardown_defined), :atm_teardown_undefined)
    |> add_unless(flag(record, :encryption_enabled), :atm_traffic_unencrypted)
  end

  defp atm_network_reasons(reasons, _record), do: reasons

  defp mpls_network_reasons(reasons, %{kind: :mpls_network} = record) do
    reasons
    |> add_unless(flag(record, :label_path_defined), :mpls_label_path_undefined)
    |> add_unless(flag(record, :quality_of_service_defined), :mpls_quality_undefined)
    |> add_unless(flag(record, :separate_encryption_defined), :mpls_without_encryption)
    |> add_unless(flag(record, :encryption_enabled), :mpls_traffic_unencrypted)
  end

  defp mpls_network_reasons(reasons, _record), do: reasons

  defp wan_edge_reasons(reasons, %{kind: :wan_edge} = record) do
    reasons
    |> add_unless(flag(record, :demarcation_defined), :demarcation_undefined)
    |> add_unless(flag(record, :ownership_split_defined), :edge_ownership_undefined)
    |> add_unless(flag(record, :clock_source_defined), :edge_clock_undefined)
    |> add_unless(flag(record, :provider_equipment_secured), :edge_equipment_unsecured)
    |> add_unless(flag(record, :encryption_enabled), :wan_edge_unencrypted)
  end

  defp wan_edge_reasons(reasons, _record), do: reasons

  defp network_device_reasons(reasons, %{kind: :network_device} = record) do
    reasons
    |> add_unless(flag(record, :device_inventoried), :device_uninventoried)
    |> add_unless(flag(record, :device_layer_defined), :device_layer_undefined)
    |> add_unless(flag(record, :management_secured), :device_management_unsecured)
  end

  defp network_device_reasons(reasons, _record), do: reasons

  defp repeater_reasons(reasons, %{kind: :repeater} = record) do
    reasons
    |> add_unless(flag(record, :signal_regeneration_defined), :repeater_regeneration_undefined)
    |> add_unless(flag(record, :segment_length_reviewed), :repeater_segment_unreviewed)
    |> add_unless(flag(record, :replacement_defined), :repeater_replacement_undefined)
  end

  defp repeater_reasons(reasons, _record), do: reasons

  defp hub_reasons(reasons, %{kind: :hub} = record) do
    reasons
    |> add_unless(flag(record, :encryption_enabled), :hub_sniffing_exposure)
    |> add_unless(flag(record, :collision_domain_scoped), :hub_collision_domain_unscoped)
    |> add_unless(
      flag(record, :tap_use_approved) or flag(record, :replacement_defined),
      :hub_use_unjustified
    )
  end

  defp hub_reasons(reasons, _record), do: reasons

  defp bridge_reasons(reasons, %{kind: :bridge} = record) do
    reasons
    |> add_unless(flag(record, :mac_table_monitored), :bridge_mac_table_unmonitored)
    |> add_unless(flag(record, :unknown_flood_scoped), :bridge_unknown_flood_unscoped)
    |> add_unless(
      flag(record, :same_segment_exposure_reviewed),
      :bridge_segment_exposure_unreviewed
    )
    |> add_unless(flag(record, :replacement_defined), :bridge_replacement_undefined)
  end

  defp bridge_reasons(reasons, _record), do: reasons

  defp switch_reasons(reasons, %{kind: :switch} = record) do
    reasons
    |> add_unless(flag(record, :mac_table_monitored), :switch_cam_unmonitored)
    |> add_unless(flag(record, :port_isolation_defined), :switch_port_isolation_undefined)
    |> add_unless(flag(record, :mac_spoofing_monitored), :switch_mac_spoofing_unmonitored)
    |> add_if(
      Map.get(record, :switch_forwarding, :store_and_forward) == :cut_through and
        not flag(record, :frame_integrity_verified),
      :cut_through_integrity_unverified
    )
  end

  defp switch_reasons(reasons, _record), do: reasons

  defp vlan_reasons(reasons, %{kind: :vlan} = record) do
    reasons
    |> add_unless(flag(record, :default_vlan_disabled), :default_vlan_enabled)
    |> add_unless(flag(record, :trunk_secured), :vlan_trunk_unsecured)
    |> add_unless(flag(record, :broadcast_scope_defined), :vlan_broadcast_unscoped)
    |> add_unless(
      flag(record, :inter_vlan_routing_controlled),
      :inter_vlan_routing_uncontrolled
    )
  end

  defp vlan_reasons(reasons, _record), do: reasons

  defp router_reasons(reasons, %{kind: :router} = record) do
    reasons
    |> add_unless(flag(record, :route_policy_defined), :route_policy_undefined)
    |> add_unless(flag(record, :anti_spoofing_defined), :router_anti_spoofing_undefined)
    |> add_unless(flag(record, :management_secured), :router_management_unsecured)
    |> add_unless(flag(record, :perimeter_defined), :router_perimeter_undefined)
  end

  defp router_reasons(reasons, _record), do: reasons

  defp firewall_reasons(reasons, %{kind: :firewall} = record) do
    reasons
    |> add_unless(flag(record, :default_deny_defined), :firewall_default_allow)
    |> add_unless(flag(record, :spoofed_source_blocked), :firewall_spoofed_source_allowed)
    |> add_unless(flag(record, :services_minimized), :firewall_services_unminimized)
    |> add_unless(flag(record, :rule_review_defined), :firewall_rules_unreviewed)
    |> add_unless(flag(record, :perimeter_defined), :firewall_perimeter_undefined)
    |> add_unless(flag(record, :inbound_filtering_defined), :firewall_inbound_unfiltered)
    |> add_unless(flag(record, :outbound_filtering_defined), :firewall_outbound_unfiltered)
    |> add_unless(flag(record, :allowed_services_enumerated), :firewall_services_unenumerated)
    |> add_unless(flag(record, :explicit_deny_defined), :firewall_deny_implicit_only)
    |> add_unless(flag(record, :per_rule_logging_defined), :firewall_logging_undefined)
    |> add_unless(flag(record, :high_volume_logging_scoped), :firewall_logging_unscoped)
  end

  defp firewall_reasons(reasons, _record), do: reasons

  defp coaxial_cable_reasons(reasons, %{kind: :coaxial_cable} = record) do
    reasons
    |> add_unless(flag(record, :impedance_matched), :coaxial_impedance_unmatched)
    |> add_unless(flag(record, :interference_reviewed), :coaxial_interference_unreviewed)
    |> add_unless(flag(record, :segment_length_reviewed), :coaxial_length_unreviewed)
    |> add_unless(flag(record, :termination_verified), :coaxial_termination_unverified)
  end

  defp coaxial_cable_reasons(reasons, _record), do: reasons

  defp twisted_pair_reasons(reasons, %{kind: :twisted_pair} = record) do
    reasons
    |> add_unless(flag(record, :capacity_fit_defined), :twisted_pair_capacity_unfit)
    |> add_unless(flag(record, :interference_reviewed), :twisted_pair_interference_unreviewed)
    |> add_unless(flag(record, :termination_verified), :twisted_pair_termination_unverified)
    |> add_if(
      Map.get(record, :cable_type, :unshielded_twisted_pair) ==
        :shielded_twisted_pair and not flag(record, :shielding_defined),
      :twisted_pair_shielding_undefined
    )
  end

  defp twisted_pair_reasons(reasons, _record), do: reasons

  defp fiber_optic_cable_reasons(reasons, %{kind: :fiber_optic_cable} = record) do
    reasons
    |> add_unless(flag(record, :physical_protection_defined), :fiber_physical_unprotected)
    |> add_unless(flag(record, :termination_verified), :fiber_termination_unverified)
    |> add_unless(flag(record, :segment_length_reviewed), :fiber_length_unreviewed)
  end

  defp fiber_optic_cable_reasons(reasons, _record), do: reasons

  defp crossover_cable_reasons(reasons, %{kind: :crossover_cable} = record) do
    reasons
    |> add_unless(flag(record, :two_devices_only), :crossover_device_count_unscoped)
    |> add_unless(flag(record, :transmit_receive_crossed), :crossover_pairs_uncrossed)
    |> add_unless(flag(record, :temporary_use_scoped), :crossover_use_unscoped)
  end

  defp crossover_cable_reasons(reasons, _record), do: reasons

  defp cable_category_reasons(reasons, %{kind: :cable_category} = record) do
    reasons
    |> add_unless(flag(record, :capacity_fit_defined), :cable_category_capacity_unfit)
    |> add_if(
      Map.get(record, :cable_category, :category_6) in [:category_1, :category_2],
      :cable_category_legacy_data
    )
  end

  defp cable_category_reasons(reasons, _record), do: reasons

  defp signal_reasons(reasons, %{kind: :signal} = record) do
    reasons
    |> add_unless(flag(record, :noise_immunity_defined), :signal_noise_unreviewed)
    |> add_unless(flag(record, :conversion_validated), :signal_conversion_unvalidated)
    |> add_if(
      Map.get(record, :signal_type, :digital) == :analog and
        not flag(record, :sampling_defined),
      :analog_sampling_undefined
    )
  end

  defp signal_reasons(reasons, _record), do: reasons

  defp communication_timing_reasons(reasons, %{kind: :communication_timing} = record) do
    case Map.get(record, :timing_mode, :synchronous) do
      :asynchronous ->
        reasons
        |> add_unless(flag(record, :data_rate_agreed), :data_rate_unagreed)
        |> add_unless(flag(record, :start_bits_defined), :start_bits_undefined)
        |> add_unless(flag(record, :stop_bits_defined), :stop_bits_undefined)
        |> add_unless(flag(record, :overhead_reviewed), :timing_overhead_unreviewed)

      :synchronous ->
        reasons
        |> add_unless(flag(record, :clock_synchronized), :clock_unsynchronized)
        |> add_unless(flag(record, :overhead_reviewed), :timing_overhead_unreviewed)
        |> add_unless(flag(record, :hardware_cost_reviewed), :synchronisation_cost_unreviewed)
    end
  end

  defp communication_timing_reasons(reasons, _record), do: reasons

  defp interface_addressing_reasons(reasons, %{kind: :interface_addressing} = record) do
    reasons
    |> add_unless(flag(record, :mac_unique), :mac_address_not_unique)
    |> add_unless(flag(record, :oui_validated), :oui_unvalidated)
    |> add_unless(flag(record, :interface_inventory_defined), :interface_inventory_undefined)
    |> add_unless(flag(record, :ip_location_updated), :ip_location_stale)
    |> add_unless(flag(record, :subnet_mask_defined), :subnet_mask_undefined)
    |> add_unless(flag(record, :address_roles_separated), :address_roles_conflated)
  end

  defp interface_addressing_reasons(reasons, _record), do: reasons

  defp address_resolution_reasons(reasons, %{kind: :address_resolution} = record) do
    reasons =
      reasons
      |> add_unless(flag(record, :resolution_broadcast_scoped), :resolution_broadcast_unscoped)
      |> add_unless(flag(record, :resolution_reply_validated), :resolution_reply_unvalidated)
      |> add_unless(flag(record, :resolution_cache_monitored), :resolution_cache_unmonitored)
      |> add_unless(flag(record, :router_boundary_respected), :resolution_router_boundary_ignored)

    if Map.get(record, :resolution_protocol, :arp) == :rarp do
      add_unless(
        reasons,
        flag(record, :reverse_resolution_justified),
        :reverse_resolution_unjustified
      )
    else
      reasons
    end
  end

  defp address_resolution_reasons(reasons, _record), do: reasons

  defp routing_protocol_reasons(reasons, %{kind: :routing_protocol} = record) do
    reasons =
      reasons
      |> add_unless(flag(record, :neighbors_identified), :routing_neighbors_unidentified)
      |> add_unless(flag(record, :metrics_defined), :routing_metrics_undefined)
      |> add_unless(flag(record, :routing_table_protected), :routing_table_unprotected)
      |> add_unless(flag(record, :convergence_monitored), :routing_convergence_unmonitored)

    case Map.get(record, :routing_family, :link_state) do
      :distance_vector ->
        add_unless(reasons, flag(record, :loop_prevention_defined), :routing_loop_unprevented)

      :link_state ->
        reasons
        |> add_unless(flag(record, :topology_database_complete), :topology_database_incomplete)
        |> add_unless(flag(record, :shortest_path_calculated), :shortest_path_uncalculated)

      :exterior_gateway ->
        reasons
        |> add_unless(flag(record, :autonomous_system_defined), :autonomous_system_undefined)
        |> add_unless(flag(record, :peer_authenticated), :routing_peer_unauthenticated)
    end
  end

  defp routing_protocol_reasons(reasons, _record), do: reasons

  defp distance_vector_routing_reasons(reasons, %{kind: :distance_vector_routing} = record) do
    reasons
    |> add_unless(flag(record, :neighbors_identified), :routing_neighbors_unidentified)
    |> add_unless(flag(record, :metrics_defined), :routing_metrics_undefined)
    |> add_unless(flag(record, :routing_table_protected), :routing_table_unprotected)
    |> add_unless(flag(record, :convergence_monitored), :routing_convergence_unmonitored)
    |> add_unless(flag(record, :loop_prevention_defined), :routing_loop_unprevented)
    |> add_unless(flag(record, :split_horizon_defined), :split_horizon_undefined)
    |> add_unless(flag(record, :poison_reverse_defined), :poison_reverse_undefined)
    |> add_unless(flag(record, :hold_down_timers_defined), :hold_down_timers_undefined)
    |> add_unless(flag(record, :maximum_hop_defined), :maximum_hop_undefined)
  end

  defp distance_vector_routing_reasons(reasons, _record), do: reasons

  defp rip_routing_reasons(reasons, %{kind: :rip_routing} = record) do
    reasons
    |> add_if(Map.get(record, :hop_count, 0) > 15, :rip_destination_unreachable)
    |> add_unless(flag(record, :bandwidth_considered), :rip_bandwidth_ignored)
    |> add_unless(flag(record, :load_balance_defined), :rip_load_balance_undefined)
    |> add_unless(flag(record, :maximum_hop_defined), :maximum_hop_undefined)
    |> add_unless(flag(record, :loop_prevention_defined), :routing_loop_unprevented)
    |> add_if(
      Map.get(record, :update_interval_seconds, 30) != 30,
      :rip_update_interval_unexpected
    )
  end

  defp rip_routing_reasons(reasons, _record), do: reasons

  defp link_state_routing_reasons(reasons, %{kind: :link_state_routing} = record) do
    reasons
    |> add_unless(flag(record, :topology_database_complete), :topology_database_incomplete)
    |> add_unless(flag(record, :shortest_path_calculated), :shortest_path_uncalculated)
    |> add_unless(flag(record, :topology_view_consistent), :topology_view_inconsistent)
    |> add_unless(flag(record, :event_updates_defined), :event_updates_undefined)
    |> add_unless(flag(record, :bandwidth_considered), :link_state_bandwidth_ignored)
    |> add_unless(flag(record, :convergence_monitored), :routing_convergence_unmonitored)
  end

  defp link_state_routing_reasons(reasons, _record), do: reasons

  defp border_gateway_routing_reasons(reasons, %{kind: :border_gateway_routing} = record) do
    reasons =
      reasons
      |> add_unless(flag(record, :autonomous_system_defined), :autonomous_system_undefined)
      |> add_unless(flag(record, :peer_authenticated), :routing_peer_unauthenticated)
      |> add_unless(
        flag(record, :topology_consistency_monitored),
        :bgp_topology_consistency_unmonitored
      )

    case Map.get(record, :bgp_routing_type, :inter_autonomous) do
      :inter_autonomous ->
        add_unless(reasons, flag(record, :peer_same_network), :bgp_peer_network_unshared)

      :intra_autonomous ->
        add_unless(reasons, flag(record, :exit_point_defined), :bgp_exit_point_undefined)

      :pass_through ->
        add_unless(reasons, flag(record, :transit_policy_defined), :bgp_transit_policy_undefined)
    end
  end

  defp border_gateway_routing_reasons(reasons, _record), do: reasons

  defp routing_comparison_reasons(reasons, %{kind: :routing_comparison} = record) do
    reasons
    |> add_unless(flag(record, :metrics_defined), :routing_metrics_undefined)
    |> add_unless(flag(record, :bandwidth_considered), :routing_bandwidth_unconsidered)
    |> add_unless(flag(record, :convergence_monitored), :routing_convergence_unmonitored)
    |> add_unless(flag(record, :topology_view_consistent), :topology_view_inconsistent)
    |> add_unless(flag(record, :expansion_cost_reviewed), :routing_scale_unreviewed)
  end

  defp routing_comparison_reasons(reasons, _record), do: reasons

  defp software_defined_network_reasons(reasons, %{kind: :software_defined_network} = record) do
    reasons
    |> add_unless(flag(record, :control_data_separated), :control_data_planes_conflated)
    |> add_unless(flag(record, :controller_authenticated), :sdn_controller_unauthenticated)
    |> add_unless(flag(record, :controller_tls_enabled), :sdn_controller_unencrypted)
    |> add_unless(flag(record, :forwarding_table_audited), :forwarding_table_unaudited)
    |> add_unless(flag(record, :controller_redundant), :sdn_controller_single_point)
    |> add_unless(flag(record, :plane_access_scoped), :network_plane_access_unscoped)
  end

  defp software_defined_network_reasons(reasons, _record), do: reasons

  defp content_distribution_network_reasons(
         reasons,
         %{kind: :content_distribution_network} = record
       ) do
    reasons
    |> add_unless(flag(record, :cache_distribution_defined), :cache_distribution_undefined)
    |> add_unless(flag(record, :closest_server_selected), :closest_cache_unselected)
    |> add_unless(flag(record, :origin_protected), :cdn_origin_unprotected)
    |> add_unless(flag(record, :cache_invalidation_defined), :cache_invalidation_undefined)
    |> add_unless(flag(record, :latency_monitored), :cdn_latency_unmonitored)
    |> add_unless(flag(record, :availability_monitored), :cdn_availability_unmonitored)
  end

  defp content_distribution_network_reasons(reasons, _record), do: reasons

  defp remote_access_channel_reasons(reasons, %{kind: :remote_access_channel} = record) do
    reasons
    |> add_if(flag(record, :source_address_only), :remote_access_node_only)
    |> add_unless(flag(record, :remote_user_authenticated), :remote_user_unauthenticated)
    |> add_unless(flag(record, :remote_node_authenticated), :remote_node_unauthenticated)
    |> add_unless(flag(record, :approved_address_list_defined), :approved_addresses_undefined)
    |> add_unless(flag(record, :confidentiality_protected), :remote_confidentiality_unprotected)
    |> add_unless(flag(record, :integrity_protected), :integrity_unprotected)
    |> add_unless(flag(record, :availability_protected), :remote_availability_unprotected)
  end

  defp remote_access_channel_reasons(reasons, _record), do: reasons

  defp virtual_private_network_reasons(reasons, %{kind: :virtual_private_network} = record) do
    reasons
    |> add_unless(flag(record, :tunnel_encryption_enabled), :vpn_traffic_unencrypted)
    |> add_unless(flag(record, :tunnel_endpoints_authenticated), :vpn_endpoint_unauthenticated)
    |> add_unless(flag(record, :integrity_protected), :integrity_unprotected)
    |> add_unless(flag(record, :quality_of_service_defined), :vpn_quality_undefined)
    |> add_unless(flag(record, :cost_reviewed), :vpn_cost_unreviewed)
    |> add_unless(flag(record, :flexibility_reviewed), :vpn_flexibility_unreviewed)
    |> add_unless(flag(record, :public_network_risk_reviewed), :vpn_public_risk_unreviewed)
    |> add_unless(
      flag(record, :performance_guarantee_reviewed),
      :vpn_performance_guarantee_unreviewed
    )
  end

  defp virtual_private_network_reasons(reasons, _record), do: reasons

  defp remote_access_mode_reasons(reasons, %{kind: :remote_access_mode} = record) do
    case Map.get(record, :vpn_access_mode, :client_to_site) do
      :client_to_site ->
        reasons
        |> add_unless(flag(record, :client_software_installed), :vpn_client_software_absent)
        |> add_unless(flag(record, :border_gateway_defined), :vpn_border_gateway_undefined)
        |> add_unless(flag(record, :personal_firewall_enabled), :client_firewall_absent)
        |> add_unless(flag(record, :antivirus_current), :client_antivirus_stale)
        |> add_unless(flag(record, :client_posture_enforced), :client_posture_unenforced)

      :site_to_site ->
        reasons
        |> add_unless(flag(record, :local_gateway_defined), :local_gateway_undefined)
        |> add_unless(flag(record, :remote_gateway_defined), :remote_gateway_undefined)
        |> add_unless(flag(record, :tunnel_encryption_enabled), :vpn_traffic_unencrypted)
        |> add_unless(
          flag(record, :tunnel_endpoints_authenticated),
          :vpn_endpoint_unauthenticated
        )
    end
  end

  defp remote_access_mode_reasons(reasons, _record), do: reasons

  defp vpn_trust_boundary_reasons(reasons, %{kind: :vpn_trust_boundary} = record) do
    reasons
    |> add_if(
      not flag(record, :peer_same_organization) and
        not flag(record, :gateway_traffic_restricted),
      :partner_tunnel_unrestricted
    )
    |> add_unless(flag(record, :minimum_necessary_defined), :tunnel_minimum_undefined)
    |> add_unless(flag(record, :post_decryption_inspected), :tunnel_bypasses_inspection)
    |> add_unless(flag(record, :client_posture_enforced), :client_posture_unenforced)
  end

  defp vpn_trust_boundary_reasons(reasons, _record), do: reasons

  defp ipsec_service_reasons(reasons, %{kind: :ipsec_service} = record) do
    reasons
    |> add_unless(flag(record, :open_standard_used), :proprietary_tunnel_standard)
    |> add_unless(flag(record, :interoperability_verified), :interoperability_unverified)
    |> add_unless(flag(record, :confidentiality_protected), :remote_confidentiality_unprotected)
    |> add_unless(flag(record, :integrity_protected), :integrity_unprotected)
    |> add_unless(flag(record, :peer_authenticated), :peer_unauthenticated)
    |> add_unless(flag(record, :replay_protected), :replay_unprotected)
    |> add_unless(flag(record, :transparent_to_infrastructure), :tunnel_not_transparent)
    |> add_unless(flag(record, :scale_reviewed), :tunnel_scale_unreviewed)
  end

  defp ipsec_service_reasons(reasons, _record), do: reasons

  defp authentication_header_reasons(reasons, %{kind: :authentication_header} = record) do
    reasons
    |> add_unless(flag(record, :immutable_fields_hashed), :immutable_fields_unhashed)
    |> add_unless(flag(record, :mutable_fields_excluded), :mutable_fields_hashed)
    |> add_unless(flag(record, :source_address_authenticated), :packet_source_unauthenticated)
    |> add_unless(flag(record, :integrity_protected), :integrity_unprotected)
    |> add_unless(flag(record, :sequence_tracked), :packet_sequence_untracked)
    |> add_unless(flag(record, :replay_protected), :replay_unprotected)
    |> add_unless(flag(record, :rekey_before_sequence_wrap), :sequence_wrap_unhandled)
    |> add_unless(flag(record, :algorithm_negotiable), :hash_algorithm_fixed)
  end

  defp authentication_header_reasons(reasons, _record), do: reasons

  defp encapsulating_security_payload_reasons(
         reasons,
         %{kind: :encapsulating_security_payload} = record
       ) do
    reasons
    |> add_if(
      flag(record, :null_encryption_used) and flag(record, :null_authentication_used),
      :esp_protection_disabled
    )
    |> add_unless(
      flag(record, :payload_encrypted) or flag(record, :null_encryption_used),
      :payload_unencrypted
    )
    |> add_unless(flag(record, :integrity_protected), :integrity_unprotected)
    |> add_unless(flag(record, :peer_authenticated), :peer_unauthenticated)
    |> add_unless(flag(record, :sequence_tracked), :packet_sequence_untracked)
    |> add_unless(flag(record, :replay_protected), :replay_unprotected)
    |> add_unless(flag(record, :algorithm_negotiable), :cipher_algorithm_fixed)
  end

  defp encapsulating_security_payload_reasons(reasons, _record), do: reasons

  defp ipsec_mode_reasons(reasons, %{kind: :ipsec_mode} = record) do
    case Map.get(record, :mode, :tunnel) do
      :tunnel ->
        reasons
        |> add_unless(flag(record, :inner_packet_wrapped), :inner_packet_unwrapped)
        |> add_unless(flag(record, :outer_destination_is_gateway), :outer_destination_not_gateway)
        |> add_unless(flag(record, :remote_gateway_defined), :remote_gateway_undefined)

      :transport ->
        reasons
        |> add_unless(flag(record, :host_pair_defined), :host_pair_undefined)
        |> add_unless(flag(record, :peer_authenticated), :peer_unauthenticated)
    end
  end

  defp ipsec_mode_reasons(reasons, _record), do: reasons

  defp remote_access_management_reasons(reasons, %{kind: :remote_access_management} = record) do
    reasons
    |> add_unless(flag(record, :layered_controls_defined), :remote_access_single_layer)
    |> add_unless(flag(record, :tunnel_encryption_enabled), :vpn_traffic_unencrypted)
    |> add_unless(flag(record, :central_aaa_defined), :central_aaa_undefined)
    |> add_unless(flag(record, :remote_control_scoped), :remote_control_unscoped)
    |> add_unless(flag(record, :endpoint_authenticated), :endpoint_unauthenticated)
    |> add_unless(flag(record, :remote_user_authenticated), :remote_user_unauthenticated)
  end

  defp remote_access_management_reasons(reasons, _record), do: reasons

  defp centralized_authentication_reasons(
         reasons,
         %{kind: :centralized_authentication} = record
       ) do
    reasons
    |> add_unless(flag(record, :central_aaa_defined), :central_aaa_undefined)
    |> add_unless(flag(record, :per_service_credentials_removed), :per_service_credentials_kept)
    |> add_unless(flag(record, :attribute_pairs_defined), :attribute_pairs_undefined)
    |> add_unless(flag(record, :accounting_defined), :aaa_accounting_undefined)
  end

  defp centralized_authentication_reasons(reasons, _record), do: reasons

  defp tacacs_service_reasons(reasons, %{kind: :tacacs_service} = record) do
    reasons
    |> add_unless(flag(record, :reliable_transport_used), :aaa_transport_unreliable)
    |> add_unless(flag(record, :attribute_pairs_defined), :attribute_pairs_undefined)
    |> add_unless(flag(record, :accounting_defined), :aaa_accounting_undefined)
    |> add_unless(flag(record, :watchdog_defined), :aaa_watchdog_undefined)
    |> add_if(
      Map.get(record, :aaa_protocol, :radius) == :tacacs and
        not flag(record, :tunnel_encryption_enabled),
      :aaa_traffic_unencrypted
    )
  end

  defp tacacs_service_reasons(reasons, _record), do: reasons

  defp radius_service_reasons(reasons, %{kind: :radius_service} = record) do
    reasons
    |> add_unless(flag(record, :challenge_handled), :aaa_challenge_unhandled)
    |> add_unless(flag(record, :accounting_defined), :aaa_accounting_undefined)
    |> add_unless(flag(record, :status_probes_defined), :aaa_status_unprobed)
    |> add_unless(flag(record, :attribute_pairs_defined), :attribute_pairs_undefined)
  end

  defp radius_service_reasons(reasons, _record), do: reasons

  defp diameter_service_reasons(reasons, %{kind: :diameter_service} = record) do
    reasons
    |> add_unless(flag(record, :reliable_transport_used), :aaa_transport_unreliable)
    |> add_unless(flag(record, :attribute_pairs_defined), :attribute_pairs_undefined)
    |> add_unless(flag(record, :error_notification_defined), :aaa_errors_unnotified)
    |> add_unless(flag(record, :accounting_defined), :aaa_accounting_undefined)
    |> add_unless(flag(record, :migration_path_defined), :aaa_migration_undefined)
  end

  defp diameter_service_reasons(reasons, _record), do: reasons

  defp link_authentication_reasons(reasons, %{kind: :link_authentication} = record) do
    case Map.get(record, :link_auth_method, :chap) do
      :pap ->
        reasons
        |> add_if(true, :password_replayable)
        |> add_if(flag(record, :password_sent_cleartext), :cleartext_credentials_exposed)

      :chap ->
        reasons
        |> add_if(flag(record, :password_sent_cleartext), :cleartext_credentials_exposed)
        |> add_unless(flag(record, :challenge_unpredictable), :challenge_predictable)
        |> add_unless(flag(record, :response_computed_from_secret), :response_not_secret_bound)
        |> add_unless(flag(record, :reconfirmation_defined), :reconfirmation_undefined)
        |> add_unless(flag(record, :replay_protected), :replay_unprotected)
    end
  end

  defp link_authentication_reasons(reasons, _record), do: reasons

  defp serial_link_protocol_reasons(reasons, %{kind: :serial_link_protocol} = record) do
    case Map.get(record, :serial_protocol, :ppp) do
      :slip ->
        reasons
        |> add_if(true, :serial_link_legacy)
        |> add_unless(flag(record, :error_detection_defined), :link_errors_undetected)

      :ppp ->
        reasons
        |> add_unless(flag(record, :error_detection_defined), :link_errors_undetected)
        |> add_unless(flag(record, :login_defined), :link_login_undefined)
        |> add_if(
          Map.get(record, :link_auth_method, :chap) == :pap,
          :password_replayable
        )
    end
  end

  defp serial_link_protocol_reasons(reasons, _record), do: reasons

  defp tunneling_protocol_reasons(reasons, %{kind: :tunneling_protocol} = record) do
    reasons
    |> add_unless(flag(record, :encapsulation_defined), :tunnel_encapsulation_undefined)
    |> add_unless(flag(record, :control_channel_defined), :tunnel_control_undefined)
    |> add_unless(flag(record, :peer_authenticated), :peer_unauthenticated)
    |> add_unless(flag(record, :paired_with_encryption), :tunnel_without_confidentiality)
    |> add_if(
      Map.get(record, :tunnel_protocol_name, :l2tp) == :pptp,
      :legacy_tunnel_protocol
    )
  end

  defp tunneling_protocol_reasons(reasons, _record), do: reasons

  defp layer3_address_filtering_reasons(reasons, %{kind: :layer3_address_filtering} = record) do
    reasons
    |> add_unless(flag(record, :known_bad_source_blocked), :known_bad_source_allowed)
    |> add_unless(flag(record, :private_source_blocked), :private_source_allowed_inbound)
    |> add_unless(flag(record, :bogon_source_blocked), :bogon_source_allowed_inbound)
    |> add_unless(flag(record, :own_space_source_blocked), :own_space_source_allowed_inbound)
    |> add_unless(flag(record, :external_interface_enforced), :address_filter_not_at_edge)
    |> add_unless(flag(record, :geographic_filter_scoped), :geographic_filter_unscoped)
    |> add_unless(
      flag(record, :geographic_bypass_acknowledged),
      :geographic_bypass_unacknowledged
    )
    |> add_unless(flag(record, :blocklist_freshness_reviewed), :blocklist_stale)
    |> add_unless(flag(record, :false_positive_reviewed), :filter_false_positives_unreviewed)
    |> add_unless(flag(record, :unused_destination_blocked), :unused_destination_open)
  end

  defp layer3_address_filtering_reasons(reasons, _record), do: reasons

  defp packet_filtering_firewall_reasons(reasons, %{kind: :packet_filtering_firewall} = record) do
    reasons
    |> add_unless(flag(record, :per_packet_header_checked), :packet_header_unchecked)
    |> add_unless(flag(record, :default_deny_defined), :packet_filter_default_allow)
    |> add_unless(
      flag(record, :stateless_limit_acknowledged),
      :stateless_limit_unacknowledged
    )
    |> add_unless(
      flag(record, :complementary_controls_defined),
      :packet_filter_without_complement
    )
    |> add_if(flag(record, :sole_control), :packet_filter_sole_control)
  end

  defp packet_filtering_firewall_reasons(reasons, _record), do: reasons

  defp stateful_inspection_firewall_reasons(
         reasons,
         %{kind: :stateful_inspection_firewall} = record
       ) do
    reasons
    |> add_unless(flag(record, :state_table_defined), :state_table_missing)
    |> add_unless(flag(record, :connection_state_checked), :connection_state_unchecked)
    |> add_unless(flag(record, :default_deny_defined), :stateful_default_allow)
    |> add_unless(flag(record, :state_capacity_reviewed), :state_capacity_unreviewed)
    |> add_unless(flag(record, :state_expiry_defined), :state_expiry_undefined)
  end

  defp stateful_inspection_firewall_reasons(reasons, _record), do: reasons

  defp proxy_firewall_reasons(reasons, %{kind: :proxy_firewall} = record) do
    reasons
    |> add_unless(flag(record, :client_connection_terminated), :proxy_client_not_terminated)
    |> add_unless(flag(record, :server_connection_terminated), :proxy_server_not_terminated)
    |> add_unless(flag(record, :packet_drop_enforced), :proxy_drop_unenforced)
    |> add_unless(flag(record, :default_deny_defined), :proxy_default_allow)
  end

  defp proxy_firewall_reasons(reasons, _record), do: reasons

  defp circuit_level_proxy_firewall_reasons(
         reasons,
         %{kind: :circuit_level_proxy_firewall} = record
       ) do
    reasons
    |> add_unless(flag(record, :virtual_circuit_defined), :virtual_circuit_undefined)
    |> add_unless(flag(record, :client_authenticated), :circuit_client_unauthenticated)
    |> add_if(flag(record, :application_proxy_software_used), :circuit_application_proxy_used)
    |> add_unless(flag(record, :adapted_utilities_defined), :adapted_utilities_undefined)
    |> add_unless(flag(record, :bidirectional_access_scoped), :circuit_access_unscoped)
    |> add_unless(flag(record, :default_deny_defined), :circuit_default_allow)
  end

  defp circuit_level_proxy_firewall_reasons(reasons, _record), do: reasons

  defp application_level_proxy_firewall_reasons(
         reasons,
         %{kind: :application_level_proxy_firewall} = record
       ) do
    reasons
    |> add_unless(flag(record, :origin_hidden), :application_origin_exposed)
    |> add_unless(
      flag(record, :intermediary_forwarding_defined),
      :intermediary_forwarding_undefined
    )
    |> add_unless(flag(record, :dual_homed_host_defined), :dual_homed_host_undefined)
    |> add_unless(flag(record, :session_history_recorded), :session_history_unrecorded)
    |> add_unless(flag(record, :application_protocol_scoped), :application_protocol_unscoped)
    |> add_unless(flag(record, :layer7_filtering_defined), :layer7_filtering_undefined)
    |> add_unless(flag(record, :default_deny_defined), :application_proxy_default_allow)
  end

  defp application_level_proxy_firewall_reasons(reasons, _record), do: reasons

  defp next_generation_firewall_reasons(reasons, %{kind: :next_generation_firewall} = record) do
    reasons
    |> add_unless(flag(record, :layer7_filtering_defined), :ngfw_layer7_undefined)
    |> add_unless(
      flag(record, :application_inspection_defined),
      :application_inspection_undefined
    )
    |> add_unless(
      flag(record, :subfunction_granularity_defined),
      :subfunction_granularity_undefined
    )
    |> add_unless(flag(record, :identity_exception_scoped), :identity_exception_unscoped)
    |> add_unless(
      flag(record, :inspection_bypass_acknowledged),
      :inspection_bypass_unacknowledged
    )
    |> add_unless(flag(record, :stateful_complement_defined), :stateful_complement_undefined)
    |> add_if(flag(record, :replaces_stateful_firewall), :ngfw_replaces_stateful)
    |> add_unless(flag(record, :default_deny_defined), :ngfw_default_allow)
  end

  defp next_generation_firewall_reasons(reasons, _record), do: reasons

  defp bastion_host_reasons(reasons, %{kind: :bastion_host} = record) do
    reasons
    |> add_unless(flag(record, :public_zone_defined), :bastion_zone_undefined)
    |> add_unless(flag(record, :self_protection_defined), :bastion_unprotected)
    |> add_unless(flag(record, :services_minimized), :bastion_services_unminimized)
    |> add_unless(flag(record, :hardening_defined), :bastion_unhardened)
    |> add_unless(flag(record, :patching_current), :bastion_unpatched)
    |> add_unless(flag(record, :logging_defined), :bastion_logging_undefined)
  end

  defp bastion_host_reasons(reasons, _record), do: reasons

  defp host_based_firewall_reasons(reasons, %{kind: :host_based_firewall} = record) do
    reasons
    |> add_unless(
      flag(record, :network_firewall_complement_defined),
      :host_firewall_without_network_layer
    )
    |> add_unless(flag(record, :tamper_protection_defined), :host_firewall_tamper_unprotected)
    |> add_unless(flag(record, :default_deny_defined), :host_firewall_default_allow)
    |> add_unless(flag(record, :logging_defined), :host_firewall_logging_undefined)
    |> add_if(flag(record, :sole_control), :host_firewall_sole_control)
  end

  defp host_based_firewall_reasons(reasons, _record), do: reasons

  defp intrusion_prevention_system_reasons(
         reasons,
         %{kind: :intrusion_prevention_system} = record
       ) do
    reasons
    |> add_unless(flag(record, :inline_placement_defined), :prevention_not_inline)
    |> add_unless(flag(record, :blocking_enforced), :prevention_blocking_unenforced)
    |> add_unless(flag(record, :application_inspection_defined), :prevention_inspection_undefined)
    |> add_unless(
      flag(record, :false_positive_tuning_defined),
      :prevention_false_positives_untuned
    )
    |> add_unless(flag(record, :monitor_before_block_defined), :prevention_blocking_unmeasured)
    |> add_unless(flag(record, :failover_defined), :prevention_failover_undefined)
    |> add_unless(flag(record, :alert_routed), :prevention_alert_unrouted)
  end

  defp intrusion_prevention_system_reasons(reasons, _record), do: reasons

  defp intrusion_detection_system_reasons(
         reasons,
         %{kind: :intrusion_detection_system} = record
       ) do
    active = Map.get(record, :detection_mode, :passive) == :active

    reasons
    |> add_unless(flag(record, :traffic_copy_defined), :detection_traffic_copy_undefined)
    |> add_unless(flag(record, :visibility_complete), :detection_visibility_incomplete)
    |> add_unless(
      flag(record, :switch_configuration_reviewed),
      :detection_switch_unreviewed
    )
    |> add_unless(flag(record, :performance_assessed), :detection_performance_unassessed)
    |> add_unless(flag(record, :alert_routed), :detection_alert_unrouted)
    |> add_unless(flag(record, :operator_triage_defined), :detection_triage_undefined)
    |> add_if(
      not active and flag(record, :passive_blocking_claimed),
      :passive_detection_claims_blocking
    )
    |> add_if(
      active and not flag(record, :active_response_defined),
      :active_detection_without_response
    )
  end

  defp intrusion_detection_system_reasons(reasons, _record), do: reasons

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
    :traceroute_mapping_unauthorized,
    :remote_access_version_legacy,
    :remote_peer_unauthenticated,
    :remote_traffic_unencrypted,
    :cleartext_credentials_exposed,
    :unauthenticated_file_transfer,
    :management_version_legacy,
    :default_management_community,
    :management_write_unscoped,
    :industrial_commands_unauthenticated,
    :industrial_network_unsegmented,
    :storage_fabric_unsegmented,
    :logical_unit_uncontrolled,
    :exchange_default_password,
    :exchange_remote_maintenance_unprotected,
    :exchange_internal_pivot_open,
    :abandoned_document_exposed,
    :multifunction_bridge_open,
    :signaling_unauthenticated,
    :signaling_unencrypted,
    :media_protocol_cleartext,
    :media_unencrypted,
    :conference_uncontrolled,
    :messaging_unencrypted,
    :desktop_share_unapproved,
    :remote_assistance_unapproved,
    :wireless_encryption_weak,
    :wireless_open,
    :wireless_network_unsegmented,
    :extranet_partner_unscoped,
    :transmission_audience_unscoped,
    :shared_path_without_redundancy,
    :collision_domain_unscoped,
    :wan_traffic_unencrypted,
    :packet_sequence_untracked,
    :virtual_circuit_unencrypted,
    :leased_line_unencrypted,
    :asymmetric_dsl_unencrypted,
    :shared_cable_unencrypted,
    :legacy_packet_unencrypted,
    :atm_traffic_unencrypted,
    :mpls_without_encryption,
    :mpls_traffic_unencrypted,
    :wan_edge_unencrypted,
    :hub_sniffing_exposure,
    :default_vlan_enabled,
    :firewall_default_allow,
    :firewall_spoofed_source_allowed,
    :private_source_allowed_inbound,
    :bogon_source_allowed_inbound,
    :own_space_source_allowed_inbound,
    :packet_filter_default_allow,
    :state_table_missing,
    :stateful_default_allow,
    :crossover_device_count_unscoped,
    :cable_category_legacy_data,
    :mac_address_not_unique,
    :resolution_reply_unvalidated,
    :routing_table_unprotected,
    :routing_loop_unprevented,
    :routing_peer_unauthenticated,
    :rip_destination_unreachable,
    :control_data_planes_conflated,
    :sdn_controller_unauthenticated,
    :sdn_controller_unencrypted,
    :cdn_origin_unprotected,
    :remote_access_node_only,
    :remote_user_unauthenticated,
    :vpn_traffic_unencrypted,
    :vpn_endpoint_unauthenticated,
    :partner_tunnel_unrestricted,
    :tunnel_bypasses_inspection,
    :client_posture_unenforced,
    :packet_source_unauthenticated,
    :esp_protection_disabled,
    :payload_unencrypted,
    :endpoint_unauthenticated,
    :aaa_traffic_unencrypted,
    :password_replayable,
    :challenge_predictable,
    :serial_link_legacy,
    :tunnel_without_confidentiality,
    :proxy_client_not_terminated,
    :proxy_server_not_terminated,
    :proxy_default_allow,
    :circuit_default_allow,
    :application_origin_exposed,
    :application_proxy_default_allow,
    :ngfw_replaces_stateful,
    :ngfw_default_allow,
    :bastion_unprotected,
    :host_firewall_default_allow,
    :prevention_not_inline,
    :passive_detection_claims_blocking,
    :active_detection_without_response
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
