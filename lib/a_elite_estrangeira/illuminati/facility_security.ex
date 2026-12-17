defmodule AEliteEstrangeira.Illuminati.FacilitySecurity do
  @moduledoc """
  Deterministic facility and physical security decision.

  Physical protection layers preventive, detective and
  deterrent controls because any single barrier can be
  defeated with the right equipment. Fences, gates,
  lighting and signs slow or discourage an intruder,
  sensors and alarms detect a breach in time to act,
  and trained people with clear orders decide, escort
  and respond. Personnel safety outranks property in
  every decision.

  Perimeter height sets the threat it answers: about
  one metre deters a casual trespasser, two metres
  resists easy climbing, and 2.4 metres with barbed
  strands answers a determined intruder. Gates match
  their class to the site, from residential to
  restricted access. A mantrap confines a person
  between two doors until identity is proven, and a
  restricted area is defined in space and time with
  trusted and untrusted zones before controls are
  placed on its perimeter.

  Deterrence educates the accidental intruder with
  clear signs and discourages the malicious one with
  visible consequence. Guards check credentials, issue
  and recover visitor badges and monitor alarms, but
  they need training, redundancy and rest, and they
  are a social engineering target. Dogs hear and see
  at night inside an enclosed perimeter, yet they
  cannot check a badge or judge intent, so warnings
  and liability control are mandatory.

  A badge authenticates only when a guard or reader
  verifies it. Photo badges need a person; encoded
  smart and proximity cards log ingress and egress
  without one, so a lost card must be reportable and
  disableable at any hour, and sensitive areas add a
  second factor beyond possession. Lighting protects
  critical areas, entrances and parking, mounted at
  least 2.4 metres high with two foot-candles, with
  standby lighting for emergencies.

  Motion detection layers active sonic, ultrasonic
  and microwave systems with passive infrared,
  acoustical-seismic and proximity sensing, because
  one technology alone can be defeated. Site selection
  weighs visibility and external markings, nearby
  hazards and crime, natural disaster exposure,
  transport access, shared tenancy beyond the first
  perimeter and proximity of emergency services.

  Facility design follows construction and fire
  standards for frame, floor slab loading, grounded
  raised flooring and slab-to-slab walls. Enclosed
  areas are assessed in every dimension: floors,
  walls and ceilings, including raised floors, vents,
  mail slots and crawl spaces. Doors minimise entry
  points without blocking emergency egress, keep
  hinges on the secure side, match the wall fire
  rating and alarm when forced. Windows use laminated,
  wired, filmed, bulletproof or explosive resistant
  glass matched to the threat.

  Locks are preventive gateways. Warded and wafer
  locks are weak; pin tumbler, interchangeable core,
  cipher, smart card and biometric locks rise in
  strength, and analysis covers mechanism, key range
  and uniqueness, association with an individual,
  copying, distribution and rekeying cost. A key is
  something held, lost or shared; a combination is
  something known, remembered after authorisation
  ends or shared. Shared keys and combinations give
  no accountability, so individual credentials with
  logging are required where attribution matters.

  Physical security underpins every logical control
  and is often overlooked, so it is risk based,
  focused on critical intellectual property, balanced
  with human safety, and owned jointly by corporate
  and information security. Its objectives add safety
  to confidentiality, integrity and availability, and
  physical access control is the central mechanism.
  A physical compromise can defeat authentication,
  encryption and redundancy that assume a secure
  physical layer, so that assumption is never made.

  Wiring closets keep cables managed in trays, never
  tangled and never intermingled between power and
  data, because disorder raises cost, invites mistakes
  and lets crosstalk corrupt signals. Closets stay
  locked, and the demarcation point where carrier
  circuits enter, often shared in multi tenant
  buildings, is tightly controlled. Server rooms are
  equally secure in all three dimensions: a steel
  door in a weak wall is poor security, every surface
  carries at least a one hour fire rating, walls run
  slab to slab and resist cutting.

  Sensitive backup media lives off site and encrypted,
  rotated by strict procedure through a bonded and
  insured carrier to a site the same disaster cannot
  reach, never informally at an employee home.
  Computers are locked down by place and device:
  servers in protected rooms or cabinets with seals,
  disabled removable media and ports and faceplate
  locks; workstations with firmware passwords, seals,
  screen filters and locked idle screens; laptops
  with cable locks and lockable luggage. Port, cable
  and switch controls enforce least privilege on
  physical interfaces.

  Threats span smoke, fire, toxins, water, temperature
  extremes, structural failure, power loss and human
  action, each weighed for people first. Earthquakes
  and structural weakening call for professional
  assessment, reinforcement or evacuation; floods
  call for moisture and humidity detection, pumps and
  evacuation, with warning sources monitored. Heating,
  ventilation and cooling are dedicated and
  controllable, on independent power with emergency
  shutoff, positive pressure, protected intakes,
  environmental monitoring, shutoff valves and drains.

  Operating conditions hold near 21 to 23 degrees
  Celsius and 40 to 60 percent relative humidity:
  excess humidity corrodes, low humidity builds static
  that destroys electronics, countered by grounding,
  antistatic flooring, mats, coverings and sprays.
  Air quality limits particulates and corrosive gases
  through filtration and controlled airflow. Electrical
  power is shielded, grounded, conditioned and routed
  away from interference; noise, electromagnetic and
  radio frequency interference are controlled, and
  faults, sags, brownouts, blackouts, spikes, surges
  and transients are distinguished by direction and
  duration so backup power answers the right event.

  Fire needs fuel, heat and oxygen, so detection and
  suppression are separate duties tied together:
  optical and ionisation smoke sensing, heat sensing
  by temperature and rate of rise, and flame sensing
  by pulsation and infrared energy detect, while
  sprinklers, extinguishers and gas discharge
  suppress. A detector without a linked response
  only announces the fire. Fire class decides the
  agent: ordinary combustibles take water, flammable
  liquids and electrical fires take gas or carbon
  dioxide, combustible metals take dry powder, and
  water on the wrong class endangers people and
  equipment. Water cools, carbon dioxide and soda
  acid displace oxygen and fuel, and clean gas
  interrupts the chemical reaction, each weighed for
  occupant safety before equipment.

  Suppression treats only the affected zone, delays
  release for investigation and evacuation, and shuts
  ventilation down before discharge. Wet pipe answers
  at once, dry pipe buys power down time, pre action
  adds manual intervention, and deluge floods too
  much for electronics. Portable extinguishers sit
  marked, unobstructed and inspected within reach of
  electrical equipment and exits. Gas must mix fully,
  reach effective concentration fast and flood the
  whole space while staying breathable; a legacy
  ozone depleting agent is maintained only where it
  already exists, never installed new.
  """

  @kinds [
    :perimeter_fence,
    :gate,
    :mantrap,
    :restricted_area,
    :deterrent,
    :guard_post,
    :guard_dog,
    :badge,
    :lighting,
    :motion_sensor,
    :site_selection,
    :facility_design,
    :enclosed_area,
    :door,
    :window,
    :lock,
    :wiring_closet,
    :demarcation_point,
    :server_room,
    :media_storage,
    :computer_lockdown,
    :physical_threat,
    :structural_event,
    :flood_control,
    :hvac,
    :environmental_conditions,
    :air_quality,
    :electrical_power,
    :fire_detection,
    :fire_suppression,
    :suppression_system,
    :portable_extinguisher,
    :gas_suppression
  ]
  @fire_detector [:optical_smoke, :ionisation_smoke, :heat, :rate_of_rise, :flame]
  @fire_class [:ordinary_combustible, :flammable_liquid, :electrical, :combustible_metal]
  @suppression_agent [:water, :soda_acid, :carbon_dioxide, :clean_gas, :dry_powder, :legacy_gas]
  @suppression_system [:wet_pipe, :dry_pipe, :pre_action, :deluge, :gas_discharge]
  @threat_type [
    :smoke_fire,
    :toxin,
    :water_flood,
    :temperature_extreme,
    :structural_failure,
    :power_loss,
    :human_action,
    :explosion,
    :utility_loss,
    :earthquake,
    :weather,
    :sabotage
  ]
  @power_event [:fault, :sag, :brownout, :blackout, :spike, :surge, :transient, :noise]
  @gate_class [:residential, :commercial, :industrial, :restricted]
  @badge_type [:photo, :smart_card, :proximity, :memory_card]
  @sensor_type [
    :sonic,
    :ultrasonic,
    :microwave,
    :passive_infrared,
    :acoustical_seismic,
    :proximity
  ]
  @window_type [:plain, :laminated, :wired, :security_film, :bulletproof, :explosive_resistant]
  @lock_type [
    :warded,
    :wafer,
    :pin_tumbler,
    :interchangeable_core,
    :cipher,
    :smart_card,
    :smart_card_passcode,
    :biometric,
    :key,
    :combination
  ]
  @boolean_fields [
    :barbed_strands,
    :human_safety_reviewed,
    :access_controlled,
    :crowd_control,
    :two_doors,
    :confines_until_identified,
    :identity_verified,
    :released_by_operator,
    :perimeter_defined,
    :zones_separated,
    :deterrence_placed,
    :detection_placed,
    :escort_procedure,
    :personnel_safety_first,
    :signs_posted,
    :consequence_visible,
    :trained,
    :clear_orders,
    :redundancy_planned,
    :rest_scheduled,
    :screened,
    :enclosed_perimeter,
    :warnings_posted,
    :liability_covered,
    :verified_by_guard_or_reader,
    :ingress_egress_logged,
    :lost_card_disableable,
    :second_factor_sensitive,
    :critical_areas_lit,
    :standby_lighting,
    :hiding_places_cleared,
    :layered_technologies,
    :alarm_response_defined,
    :visibility_reviewed,
    :markings_minimised,
    :hazards_reviewed,
    :crime_reviewed,
    :disaster_reviewed,
    :transport_reviewed,
    :shared_tenancy_reviewed,
    :emergency_services_near,
    :construction_standards_met,
    :fire_rated,
    :slab_loading_checked,
    :raised_floor_grounded,
    :slab_to_slab_walls,
    :floor_assessed,
    :wall_assessed,
    :ceiling_assessed,
    :openings_assessed,
    :hinges_secure_side,
    :egress_unblocked,
    :egress_marked,
    :monitored_alarmed,
    :solid_core,
    :panic_hardware,
    :individual_credential,
    :copying_controlled,
    :distribution_controlled,
    :rekeying_planned,
    :accountability_logged,
    :risk_based,
    :critical_assets_focused,
    :safety_balanced,
    :joint_ownership,
    :physical_layer_verified,
    :cables_managed,
    :cable_trays_used,
    :power_data_separated,
    :closet_locked,
    :demarc_access_controlled,
    :shared_demarc_reviewed,
    :dimensions_equally_secure,
    :walls_cut_resistant,
    :media_offsite,
    :media_encrypted,
    :rotation_procedure_strict,
    :carrier_bonded_insured,
    :separate_disaster_zone,
    :informal_storage_prohibited,
    :protected_location,
    :tamper_seals,
    :removable_media_disabled,
    :external_ports_disabled,
    :faceplate_locked,
    :firmware_password,
    :screen_filter,
    :idle_screen_locked,
    :cable_lock,
    :lockable_luggage,
    :port_controls,
    :switch_controls,
    :least_privilege_applied,
    :life_safety_planned,
    :threat_assessed,
    :structural_assessment_done,
    :reinforcement_planned,
    :evacuation_planned,
    :moisture_detectors,
    :humidity_detectors,
    :warning_sources_monitored,
    :pumps_installed,
    :hvac_dedicated,
    :hvac_controllable,
    :independent_power,
    :emergency_shutoff,
    :positive_pressure,
    :air_intakes_protected,
    :environment_monitored,
    :shutoff_valves,
    :positive_drains,
    :closed_loop_cooling,
    :antistatic_flooring,
    :antistatic_mats,
    :grounding_verified,
    :particulates_controlled,
    :corrosive_gases_controlled,
    :air_filtered,
    :shielding_installed,
    :power_conditioned,
    :cables_routed_safely,
    :backup_power_ready,
    :detector_tested,
    :alarm_audible_visible,
    :remote_alert_linked,
    :suppression_linked,
    :agent_matches_fire_class,
    :occupant_safety_reviewed,
    :equipment_damage_reviewed,
    :zone_identified,
    :release_delayed,
    :hvac_shutdown_before_release,
    :evacuation_window,
    :false_alarm_abort,
    :power_down_window,
    :manual_intervention_window,
    :extinguisher_marked,
    :extinguisher_unobstructed,
    :extinguisher_inspected,
    :extinguisher_reachable,
    :gas_fully_mixed,
    :gas_total_flooding,
    :legacy_agent_existing_only
  ]
  @numeric_fields [
    :fence_height_m,
    :lighting_height_m,
    :illumination_foot_candles,
    :fire_rating_hours,
    :temperature_c,
    :humidity_percent,
    :extinguisher_distance_feet,
    :gas_concentration_percent,
    :gas_breathable_limit_percent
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

  @spec fence_levels() :: [atom()]
  def fence_levels, do: [:casual_deterrence, :climb_resistant, :determined_intruder]

  @spec gate_classes() :: [atom()]
  def gate_classes, do: @gate_class

  @spec physical_threats() :: [atom()]
  def physical_threats, do: @threat_type

  @spec power_events() :: [atom()]
  def power_events, do: @power_event

  @spec fire_detectors() :: [atom()]
  def fire_detectors, do: @fire_detector

  @spec fire_classes() :: [atom()]
  def fire_classes, do: @fire_class

  @spec suppression_agents() :: [atom()]
  def suppression_agents, do: @suppression_agent

  @spec suppression_systems() :: [atom()]
  def suppression_systems, do: @suppression_system

  defp valid_record?(%{} = record) do
    Map.get(record, :kind) in @kinds and
      Map.get(record, :gate_class, :commercial) in @gate_class and
      Map.get(record, :badge_type, :smart_card) in @badge_type and
      Map.get(record, :sensor_type, :passive_infrared) in @sensor_type and
      Map.get(record, :window_type, :laminated) in @window_type and
      Map.get(record, :lock_type, :pin_tumbler) in @lock_type and
      Map.get(record, :threat_type, :smoke_fire) in @threat_type and
      Map.get(record, :power_event, :fault) in @power_event and
      Map.get(record, :fire_detector, :optical_smoke) in @fire_detector and
      Map.get(record, :fire_class, :ordinary_combustible) in @fire_class and
      Map.get(record, :suppression_agent, :water) in @suppression_agent and
      Map.get(record, :suppression_system, :pre_action) in @suppression_system and
      Enum.all?(@boolean_fields, fn field -> is_boolean(Map.get(record, field, false)) end) and
      Enum.all?(@numeric_fields, fn field ->
        value = Map.get(record, field, 0)
        is_number(value) and value >= 0
      end)
  end

  defp valid_record?(_record), do: false
  defp flag(record, field), do: Map.get(record, field, false)
  defp number(record, field), do: Map.get(record, field, 0)

  defp evaluate_record(record) do
    reasons =
      []
      |> fence_reasons(record)
      |> gate_reasons(record)
      |> mantrap_reasons(record)
      |> restricted_reasons(record)
      |> deterrent_reasons(record)
      |> guard_reasons(record)
      |> dog_reasons(record)
      |> badge_reasons(record)
      |> lighting_reasons(record)
      |> sensor_reasons(record)
      |> site_reasons(record)
      |> design_reasons(record)
      |> enclosed_reasons(record)
      |> door_reasons(record)
      |> window_reasons(record)
      |> lock_reasons(record)
      |> wiring_reasons(record)
      |> demarc_reasons(record)
      |> server_room_reasons(record)
      |> media_reasons(record)
      |> lockdown_reasons(record)
      |> threat_reasons(record)
      |> structural_reasons(record)
      |> flood_reasons(record)
      |> hvac_reasons(record)
      |> environment_reasons(record)
      |> air_reasons(record)
      |> power_reasons(record)
      |> fire_detection_reasons(record)
      |> fire_suppression_reasons(record)
      |> suppression_system_reasons(record)
      |> extinguisher_reasons(record)
      |> gas_reasons(record)

    %{
      kind: record.kind,
      status: status(record),
      decision: decide(reasons),
      reasons: reasons,
      score: max(0, 100 - 10 * length(reasons))
    }
  end

  defp status(%{kind: :perimeter_fence} = record) do
    if number(record, :fence_height_m) >= 2.4 and flag(record, :barbed_strands),
      do: :preferred,
      else: :standard
  end

  defp status(%{kind: :lock, lock_type: type})
       when type in [:smart_card_passcode, :biometric],
       do: :preferred

  defp status(%{kind: :lock, lock_type: type}) when type in [:warded, :wafer], do: :legacy
  defp status(%{kind: :badge, badge_type: :photo}), do: :legacy
  defp status(%{kind: :window, window_type: :plain}), do: :legacy

  defp status(%{kind: :media_storage} = record) do
    if flag(record, :media_offsite) and flag(record, :media_encrypted) and
         flag(record, :separate_disaster_zone),
       do: :preferred,
       else: :standard
  end

  defp status(%{kind: :server_room} = record) do
    if number(record, :fire_rating_hours) >= 1 and flag(record, :slab_to_slab_walls),
      do: :preferred,
      else: :standard
  end

  defp status(%{kind: :suppression_system, suppression_system: :pre_action}), do: :preferred
  defp status(%{kind: :fire_suppression, suppression_agent: :legacy_gas}), do: :legacy
  defp status(%{kind: :gas_suppression, suppression_agent: :legacy_gas}), do: :legacy
  defp status(_record), do: :standard

  defp fence_reasons(reasons, %{kind: :perimeter_fence} = record) do
    reasons
    |> add_if(number(record, :fence_height_m) < 1.0, :fence_below_deterrence)
    |> add_if(
      number(record, :fence_height_m) >= 2.4 and not flag(record, :barbed_strands),
      :determined_intruder_unanswered
    )
    |> add_unless(flag(record, :access_controlled), :entrances_uncontrolled)
    |> add_unless(flag(record, :human_safety_reviewed), :fence_safety_unreviewed)
  end

  defp fence_reasons(reasons, _record), do: reasons

  defp gate_reasons(reasons, %{kind: :gate} = record) do
    reasons
    |> add_unless(flag(record, :access_controlled), :gate_uncontrolled)
    |> add_unless(flag(record, :monitored_alarmed), :gate_unmonitored)
    |> add_unless(flag(record, :human_safety_reviewed), :gate_safety_unreviewed)
  end

  defp gate_reasons(reasons, _record), do: reasons

  defp mantrap_reasons(reasons, %{kind: :mantrap} = record) do
    reasons
    |> add_unless(flag(record, :two_doors), :mantrap_single_door)
    |> add_unless(flag(record, :confines_until_identified), :mantrap_does_not_confine)
    |> add_unless(flag(record, :identity_verified), :mantrap_identity_unverified)
    |> add_unless(flag(record, :released_by_operator), :mantrap_release_undefined)
  end

  defp mantrap_reasons(reasons, _record), do: reasons

  defp restricted_reasons(reasons, %{kind: :restricted_area} = record) do
    reasons
    |> add_unless(flag(record, :perimeter_defined), :restricted_perimeter_undefined)
    |> add_unless(flag(record, :zones_separated), :zones_not_separated)
    |> add_unless(flag(record, :deterrence_placed), :restricted_deterrence_absent)
    |> add_unless(flag(record, :detection_placed), :restricted_detection_absent)
    |> add_unless(flag(record, :escort_procedure), :escort_procedure_absent)
    |> add_unless(flag(record, :personnel_safety_first), :personnel_safety_not_first)
  end

  defp restricted_reasons(reasons, _record), do: reasons

  defp deterrent_reasons(reasons, %{kind: :deterrent} = record) do
    reasons
    |> add_unless(flag(record, :signs_posted), :restricted_signs_absent)
    |> add_unless(flag(record, :consequence_visible), :consequence_not_visible)
  end

  defp deterrent_reasons(reasons, _record), do: reasons

  defp guard_reasons(reasons, %{kind: :guard_post} = record) do
    reasons
    |> add_unless(flag(record, :trained), :guards_untrained)
    |> add_unless(flag(record, :clear_orders), :guard_orders_unclear)
    |> add_unless(flag(record, :redundancy_planned), :guard_redundancy_absent)
    |> add_unless(flag(record, :rest_scheduled), :guard_rest_unscheduled)
    |> add_unless(flag(record, :screened), :guards_unscreened)
  end

  defp guard_reasons(reasons, _record), do: reasons

  defp dog_reasons(reasons, %{kind: :guard_dog} = record) do
    reasons
    |> add_unless(flag(record, :enclosed_perimeter), :dog_perimeter_open)
    |> add_unless(flag(record, :warnings_posted), :dog_warnings_absent)
    |> add_unless(flag(record, :liability_covered), :dog_liability_uncovered)
  end

  defp dog_reasons(reasons, _record), do: reasons

  defp badge_reasons(reasons, %{kind: :badge} = record) do
    reasons
    |> add_unless(flag(record, :verified_by_guard_or_reader), :badge_unverified)
    |> add_if(
      Map.get(record, :badge_type, :smart_card) != :photo and
        not flag(record, :ingress_egress_logged),
      :badge_movement_unlogged
    )
    |> add_unless(flag(record, :lost_card_disableable), :lost_badge_not_disableable)
    |> add_unless(flag(record, :second_factor_sensitive), :sensitive_area_single_factor)
  end

  defp badge_reasons(reasons, _record), do: reasons

  defp lighting_reasons(reasons, %{kind: :lighting} = record) do
    reasons
    |> add_unless(flag(record, :critical_areas_lit), :critical_areas_dark)
    |> add_if(number(record, :lighting_height_m) < 2.4, :lighting_too_low)
    |> add_if(number(record, :illumination_foot_candles) < 2, :illumination_insufficient)
    |> add_unless(flag(record, :standby_lighting), :standby_lighting_absent)
    |> add_unless(flag(record, :hiding_places_cleared), :hiding_places_present)
  end

  defp lighting_reasons(reasons, _record), do: reasons

  defp sensor_reasons(reasons, %{kind: :motion_sensor} = record) do
    reasons
    |> add_unless(flag(record, :layered_technologies), :single_sensor_technology)
    |> add_unless(flag(record, :alarm_response_defined), :alarm_response_undefined)
    |> add_unless(flag(record, :detection_placed), :sensor_coverage_absent)
  end

  defp sensor_reasons(reasons, _record), do: reasons

  defp site_reasons(reasons, %{kind: :site_selection} = record) do
    reasons
    |> add_unless(flag(record, :visibility_reviewed), :site_visibility_unreviewed)
    |> add_unless(flag(record, :markings_minimised), :site_markings_advertise_target)
    |> add_unless(flag(record, :hazards_reviewed), :site_hazards_unreviewed)
    |> add_unless(flag(record, :crime_reviewed), :site_crime_unreviewed)
    |> add_unless(flag(record, :disaster_reviewed), :site_disaster_unreviewed)
    |> add_unless(flag(record, :transport_reviewed), :site_transport_unreviewed)
    |> add_unless(flag(record, :shared_tenancy_reviewed), :shared_tenancy_unreviewed)
    |> add_unless(flag(record, :emergency_services_near), :emergency_services_distant)
  end

  defp site_reasons(reasons, _record), do: reasons

  defp design_reasons(reasons, %{kind: :facility_design} = record) do
    reasons
    |> add_unless(flag(record, :construction_standards_met), :construction_standards_unmet)
    |> add_unless(flag(record, :fire_rated), :facility_not_fire_rated)
    |> add_unless(flag(record, :slab_loading_checked), :slab_loading_unchecked)
    |> add_unless(flag(record, :raised_floor_grounded), :raised_floor_ungrounded)
    |> add_unless(flag(record, :slab_to_slab_walls), :walls_not_slab_to_slab)
  end

  defp design_reasons(reasons, _record), do: reasons

  defp enclosed_reasons(reasons, %{kind: :enclosed_area} = record) do
    reasons
    |> add_unless(flag(record, :floor_assessed), :floor_unassessed)
    |> add_unless(flag(record, :wall_assessed), :wall_unassessed)
    |> add_unless(flag(record, :ceiling_assessed), :ceiling_unassessed)
    |> add_unless(flag(record, :openings_assessed), :openings_unassessed)
    |> add_unless(flag(record, :slab_to_slab_walls), :enclosed_walls_not_slab_to_slab)
  end

  defp enclosed_reasons(reasons, _record), do: reasons

  defp door_reasons(reasons, %{kind: :door} = record) do
    reasons
    |> add_unless(flag(record, :hinges_secure_side), :hinges_exposed)
    |> add_unless(flag(record, :egress_unblocked), :egress_blocked)
    |> add_unless(flag(record, :egress_marked), :egress_unmarked)
    |> add_unless(flag(record, :fire_rated), :door_fire_rating_below_wall)
    |> add_unless(flag(record, :monitored_alarmed), :door_unmonitored)
    |> add_unless(flag(record, :solid_core), :door_hollow_core)
    |> add_unless(flag(record, :panic_hardware), :panic_hardware_absent)
  end

  defp door_reasons(reasons, _record), do: reasons

  defp window_reasons(reasons, %{kind: :window} = record) do
    reasons
    |> add_if(Map.get(record, :window_type, :laminated) == :plain, :window_plain_glass)
    |> add_unless(flag(record, :monitored_alarmed), :window_unmonitored)
  end

  defp window_reasons(reasons, _record), do: reasons

  defp lock_reasons(reasons, %{kind: :lock} = record) do
    type = Map.get(record, :lock_type, :pin_tumbler)

    reasons
    |> add_if(type in [:warded, :wafer], :lock_mechanism_weak)
    |> add_unless(flag(record, :individual_credential), :lock_credential_shared)
    |> add_unless(flag(record, :accountability_logged), :lock_use_unaccountable)
    |> add_unless(flag(record, :copying_controlled), :key_copying_uncontrolled)
    |> add_unless(flag(record, :distribution_controlled), :key_distribution_uncontrolled)
    |> add_unless(flag(record, :rekeying_planned), :rekeying_unplanned)
  end

  defp lock_reasons(reasons, _record), do: reasons

  defp wiring_reasons(reasons, %{kind: :wiring_closet} = record) do
    reasons
    |> add_unless(flag(record, :closet_locked), :wiring_closet_unlocked)
    |> add_unless(flag(record, :cables_managed), :cables_unmanaged)
    |> add_unless(flag(record, :cable_trays_used), :cable_trays_absent)
    |> add_unless(flag(record, :power_data_separated), :power_data_intermingled)
    |> add_unless(flag(record, :access_controlled), :wiring_closet_uncontrolled)
  end

  defp wiring_reasons(reasons, _record), do: reasons

  defp demarc_reasons(reasons, %{kind: :demarcation_point} = record) do
    reasons
    |> add_unless(flag(record, :demarc_access_controlled), :demarc_uncontrolled)
    |> add_unless(flag(record, :shared_demarc_reviewed), :shared_demarc_unreviewed)
    |> add_unless(flag(record, :closet_locked), :demarc_unlocked)
    |> add_unless(flag(record, :monitored_alarmed), :demarc_unmonitored)
  end

  defp demarc_reasons(reasons, _record), do: reasons

  defp server_room_reasons(reasons, %{kind: :server_room} = record) do
    reasons
    |> add_unless(flag(record, :dimensions_equally_secure), :server_room_dimension_weak)
    |> add_if(number(record, :fire_rating_hours) < 1, :server_room_fire_rating_low)
    |> add_unless(flag(record, :slab_to_slab_walls), :server_room_walls_not_slab_to_slab)
    |> add_unless(flag(record, :walls_cut_resistant), :server_room_walls_cuttable)
    |> add_unless(flag(record, :access_controlled), :server_room_uncontrolled)
    |> add_unless(flag(record, :egress_unblocked), :server_room_egress_blocked)
  end

  defp server_room_reasons(reasons, _record), do: reasons

  defp media_reasons(reasons, %{kind: :media_storage} = record) do
    reasons
    |> add_unless(flag(record, :media_offsite), :media_not_offsite)
    |> add_unless(flag(record, :media_encrypted), :media_not_encrypted)
    |> add_unless(flag(record, :rotation_procedure_strict), :media_rotation_uncontrolled)
    |> add_unless(flag(record, :carrier_bonded_insured), :media_carrier_unbonded)
    |> add_unless(flag(record, :separate_disaster_zone), :media_same_disaster_zone)
    |> add_unless(flag(record, :informal_storage_prohibited), :media_informal_storage)
  end

  defp media_reasons(reasons, _record), do: reasons

  defp lockdown_reasons(reasons, %{kind: :computer_lockdown} = record) do
    reasons
    |> add_unless(flag(record, :protected_location), :computer_unprotected_location)
    |> add_unless(flag(record, :tamper_seals), :tamper_seals_absent)
    |> add_unless(flag(record, :removable_media_disabled), :removable_media_enabled)
    |> add_unless(flag(record, :external_ports_disabled), :external_ports_enabled)
    |> add_unless(flag(record, :port_controls), :port_controls_absent)
    |> add_unless(flag(record, :switch_controls), :switch_controls_absent)
    |> add_unless(flag(record, :idle_screen_locked), :idle_screen_unlocked)
    |> add_unless(flag(record, :least_privilege_applied), :physical_least_privilege_absent)
    |> add_unless(flag(record, :physical_layer_verified), :physical_layer_assumed_secure)
  end

  defp lockdown_reasons(reasons, _record), do: reasons

  defp threat_reasons(reasons, %{kind: :physical_threat} = record) do
    reasons
    |> add_unless(flag(record, :threat_assessed), :physical_threat_unassessed)
    |> add_unless(flag(record, :life_safety_planned), :life_safety_unplanned)
    |> add_unless(flag(record, :risk_based), :physical_security_not_risk_based)
    |> add_unless(flag(record, :critical_assets_focused), :critical_assets_unfocused)
    |> add_unless(flag(record, :safety_balanced), :safety_not_balanced)
    |> add_unless(flag(record, :joint_ownership), :physical_ownership_split)
    |> add_unless(flag(record, :evacuation_planned), :evacuation_unplanned)
  end

  defp threat_reasons(reasons, _record), do: reasons

  defp structural_reasons(reasons, %{kind: :structural_event} = record) do
    reasons
    |> add_unless(flag(record, :structural_assessment_done), :structural_assessment_absent)
    |> add_unless(flag(record, :reinforcement_planned), :structural_reinforcement_absent)
    |> add_unless(flag(record, :evacuation_planned), :structural_evacuation_unplanned)
    |> add_unless(flag(record, :life_safety_planned), :structural_life_safety_unplanned)
  end

  defp structural_reasons(reasons, _record), do: reasons

  defp flood_reasons(reasons, %{kind: :flood_control} = record) do
    reasons
    |> add_unless(flag(record, :moisture_detectors), :moisture_detection_absent)
    |> add_unless(flag(record, :humidity_detectors), :humidity_detection_absent)
    |> add_unless(flag(record, :warning_sources_monitored), :flood_warnings_unmonitored)
    |> add_unless(flag(record, :pumps_installed), :flood_pumps_absent)
    |> add_unless(flag(record, :evacuation_planned), :flood_evacuation_unplanned)
  end

  defp flood_reasons(reasons, _record), do: reasons

  defp hvac_reasons(reasons, %{kind: :hvac} = record) do
    reasons
    |> add_unless(flag(record, :hvac_dedicated), :hvac_not_dedicated)
    |> add_unless(flag(record, :hvac_controllable), :hvac_uncontrollable)
    |> add_unless(flag(record, :independent_power), :hvac_power_not_independent)
    |> add_unless(flag(record, :emergency_shutoff), :hvac_shutoff_absent)
    |> add_unless(flag(record, :positive_pressure), :positive_pressure_absent)
    |> add_unless(flag(record, :air_intakes_protected), :air_intakes_unprotected)
    |> add_unless(flag(record, :environment_monitored), :environment_unmonitored)
    |> add_unless(flag(record, :shutoff_valves), :utility_shutoff_valves_absent)
    |> add_unless(flag(record, :positive_drains), :positive_drains_absent)
    |> add_unless(flag(record, :closed_loop_cooling), :closed_loop_cooling_absent)
  end

  defp hvac_reasons(reasons, _record), do: reasons

  defp environment_reasons(reasons, %{kind: :environmental_conditions} = record) do
    temperature = number(record, :temperature_c)
    humidity = number(record, :humidity_percent)

    reasons
    |> add_if(temperature < 21 or temperature > 23, :temperature_out_of_range)
    |> add_if(humidity < 40 or humidity > 60, :humidity_out_of_range)
    |> add_if(humidity < 40, :static_risk_high)
    |> add_if(humidity > 60, :corrosion_risk_high)
    |> add_unless(flag(record, :grounding_verified), :grounding_unverified)
    |> add_unless(flag(record, :antistatic_flooring), :antistatic_flooring_absent)
    |> add_unless(flag(record, :antistatic_mats), :antistatic_mats_absent)
    |> add_unless(flag(record, :environment_monitored), :conditions_unmonitored)
  end

  defp environment_reasons(reasons, _record), do: reasons

  defp air_reasons(reasons, %{kind: :air_quality} = record) do
    reasons
    |> add_unless(flag(record, :particulates_controlled), :particulates_uncontrolled)
    |> add_unless(flag(record, :corrosive_gases_controlled), :corrosive_gases_uncontrolled)
    |> add_unless(flag(record, :air_filtered), :air_unfiltered)
    |> add_unless(flag(record, :positive_pressure), :air_positive_pressure_absent)
    |> add_unless(flag(record, :environment_monitored), :air_quality_unmonitored)
  end

  defp air_reasons(reasons, _record), do: reasons

  defp power_reasons(reasons, %{kind: :electrical_power} = record) do
    reasons
    |> add_unless(flag(record, :shielding_installed), :power_shielding_absent)
    |> add_unless(flag(record, :grounding_verified), :power_grounding_unverified)
    |> add_unless(flag(record, :power_conditioned), :power_unconditioned)
    |> add_unless(flag(record, :cables_routed_safely), :power_cables_routed_unsafely)
    |> add_unless(flag(record, :power_data_separated), :power_data_cables_intermingled)
    |> add_unless(flag(record, :backup_power_ready), :backup_power_absent)
    |> add_unless(flag(record, :environment_monitored), :power_events_unmonitored)
  end

  defp power_reasons(reasons, _record), do: reasons

  defp fire_detection_reasons(reasons, %{kind: :fire_detection} = record) do
    reasons
    |> add_unless(flag(record, :detector_tested), :fire_detector_untested)
    |> add_unless(flag(record, :alarm_audible_visible), :fire_alarm_not_announced)
    |> add_unless(flag(record, :remote_alert_linked), :fire_alert_not_remote)
    |> add_unless(flag(record, :suppression_linked), :detection_without_suppression)
    |> add_unless(flag(record, :zone_identified), :fire_zone_unidentified)
  end

  defp fire_detection_reasons(reasons, _record), do: reasons

  defp fire_suppression_reasons(reasons, %{kind: :fire_suppression} = record) do
    fire_class = Map.get(record, :fire_class, :ordinary_combustible)
    agent = Map.get(record, :suppression_agent, :water)

    matched =
      case {fire_class, agent} do
        {:ordinary_combustible, agent} when agent in [:water, :soda_acid] ->
          true

        {:flammable_liquid, agent}
        when agent in [:soda_acid, :carbon_dioxide, :clean_gas, :legacy_gas] ->
          true

        {:electrical, agent} when agent in [:carbon_dioxide, :clean_gas, :legacy_gas] ->
          true

        {:combustible_metal, :dry_powder} ->
          true

        _ ->
          false
      end

    reasons
    |> add_unless(
      matched and flag(record, :agent_matches_fire_class),
      :agent_mismatched_fire_class
    )
    |> add_if(
      agent == :water and fire_class in [:flammable_liquid, :electrical],
      :water_on_wrong_fire_class
    )
    |> add_if(
      agent == :legacy_gas and not flag(record, :legacy_agent_existing_only),
      :legacy_agent_new_install
    )
    |> add_unless(
      flag(record, :occupant_safety_reviewed),
      :suppression_occupant_safety_unreviewed
    )
    |> add_unless(
      flag(record, :equipment_damage_reviewed),
      :suppression_equipment_damage_unreviewed
    )
    |> add_unless(flag(record, :life_safety_planned), :fire_life_safety_unplanned)
  end

  defp fire_suppression_reasons(reasons, _record), do: reasons

  defp suppression_system_reasons(reasons, %{kind: :suppression_system} = record) do
    system = Map.get(record, :suppression_system, :pre_action)

    reasons
    |> add_unless(flag(record, :zone_identified), :suppression_zone_unidentified)
    |> add_unless(flag(record, :release_delayed), :suppression_release_immediate)
    |> add_unless(flag(record, :hvac_shutdown_before_release), :hvac_running_at_discharge)
    |> add_unless(flag(record, :evacuation_window), :suppression_evacuation_window_absent)
    |> add_unless(flag(record, :false_alarm_abort), :false_alarm_abort_absent)
    |> add_if(system == :deluge, :deluge_excessive_for_electronics)
    |> add_unless(
      system != :dry_pipe or flag(record, :power_down_window),
      :dry_pipe_power_down_absent
    )
    |> add_unless(
      system != :pre_action or flag(record, :manual_intervention_window),
      :pre_action_intervention_absent
    )
  end

  defp suppression_system_reasons(reasons, _record), do: reasons

  defp extinguisher_reasons(reasons, %{kind: :portable_extinguisher} = record) do
    reasons
    |> add_if(number(record, :extinguisher_distance_feet) > 50, :extinguisher_too_far)
    |> add_unless(flag(record, :extinguisher_marked), :extinguisher_unmarked)
    |> add_unless(flag(record, :extinguisher_unobstructed), :extinguisher_obstructed)
    |> add_unless(flag(record, :extinguisher_inspected), :extinguisher_uninspected)
    |> add_unless(flag(record, :extinguisher_reachable), :extinguisher_unreachable)
    |> add_unless(flag(record, :agent_matches_fire_class), :extinguisher_agent_mismatched)
  end

  defp extinguisher_reasons(reasons, _record), do: reasons

  defp gas_reasons(reasons, %{kind: :gas_suppression} = record) do
    concentration = number(record, :gas_concentration_percent)
    limit = number(record, :gas_breathable_limit_percent)
    agent = Map.get(record, :suppression_agent, :clean_gas)

    reasons
    |> add_unless(flag(record, :gas_fully_mixed), :gas_not_fully_mixed)
    |> add_unless(flag(record, :gas_total_flooding), :gas_not_total_flooding)
    |> add_if(concentration <= 0, :gas_concentration_insufficient)
    |> add_if(limit > 0 and concentration > limit, :gas_concentration_unbreathable)
    |> add_if(
      agent == :legacy_gas and not flag(record, :legacy_agent_existing_only),
      :legacy_gas_new_install
    )
    |> add_unless(flag(record, :occupant_safety_reviewed), :gas_occupant_safety_unreviewed)
    |> add_unless(flag(record, :evacuation_window), :gas_evacuation_window_absent)
  end

  defp gas_reasons(reasons, _record), do: reasons

  @deny_reasons [
    :fence_below_deterrence,
    :gate_uncontrolled,
    :mantrap_single_door,
    :mantrap_identity_unverified,
    :restricted_perimeter_undefined,
    :personnel_safety_not_first,
    :guards_untrained,
    :dog_perimeter_open,
    :dog_warnings_absent,
    :badge_unverified,
    :lost_badge_not_disableable,
    :critical_areas_dark,
    :alarm_response_undefined,
    :construction_standards_unmet,
    :walls_not_slab_to_slab,
    :enclosed_walls_not_slab_to_slab,
    :hinges_exposed,
    :egress_blocked,
    :lock_mechanism_weak,
    :lock_credential_shared,
    :lock_use_unaccountable,
    :wiring_closet_unlocked,
    :power_data_intermingled,
    :demarc_uncontrolled,
    :server_room_fire_rating_low,
    :server_room_walls_not_slab_to_slab,
    :server_room_egress_blocked,
    :media_not_encrypted,
    :media_informal_storage,
    :external_ports_enabled,
    :physical_layer_assumed_secure,
    :life_safety_unplanned,
    :structural_life_safety_unplanned,
    :hvac_shutoff_absent,
    :air_intakes_unprotected,
    :backup_power_absent,
    :detection_without_suppression,
    :agent_mismatched_fire_class,
    :water_on_wrong_fire_class,
    :legacy_agent_new_install,
    :fire_life_safety_unplanned,
    :gas_concentration_unbreathable,
    :legacy_gas_new_install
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

  def safety_priority_order do
    [
      :personnel_safety,
      :authorized_access,
      :equipment_protection,
      :information_protection,
      :availability
    ]
  end

  def evacuation_role_profile(:safety_warden),
    do: %{
      duty: :sweep_area_and_assist,
      exit_order: :last_out,
      reports_unaccounted: true,
      cross_trained: true
    }

  def evacuation_role_profile(:meeting_point_leader),
    do: %{
      duty: :account_for_personnel,
      exit_order: :first_out,
      reports_unaccounted: true,
      cross_trained: true
    }

  def evacuation_role_profile(:employee),
    do: %{
      duty: :evacuate_and_report,
      exit_order: :immediate,
      follows_warden: true,
      cross_trained: true
    }

  def evacuation_role_profile(_role), do: nil

  def evacuation_readiness(%{} = plan) do
    if valid_safety_booleans?(plan) do
      reasons =
        []
        |> add_unless(flag(plan, :personnel_safety_first), :personnel_safety_not_first)
        |> add_unless(flag(plan, :primary_route), :primary_route_absent)
        |> add_unless(flag(plan, :secondary_route), :secondary_route_absent)
        |> add_unless(flag(plan, :meeting_point), :meeting_point_absent)
        |> add_unless(flag(plan, :meeting_point_signed), :meeting_point_unsigned)
        |> add_unless(flag(plan, :procedure_posted), :procedure_not_posted)
        |> add_unless(
          flag(plan, :posted_in_auxiliary_areas),
          :auxiliary_areas_unposted
        )
        |> add_unless(flag(plan, :signage_high_contrast), :signage_low_contrast)
        |> add_unless(
          flag(plan, :signage_colorblind_safe),
          :signage_color_dependent
        )
        |> add_unless(flag(plan, :removable_copies), :procedure_not_carriable)
        |> add_unless(
          flag(plan, :safety_techniques_included),
          :safety_techniques_absent
        )
        |> add_unless(flag(plan, :drills_practiced), :evacuation_unpracticed)
        |> add_unless(
          flag(plan, :executive_participation),
          :drill_without_leadership
        )
        |> add_unless(flag(plan, :accounting_process), :personnel_unaccounted)
        |> add_unless(flag(plan, :cross_trained_roles), :roles_not_cross_trained)

      deny = [:personnel_safety_not_first, :primary_route_absent, :meeting_point_absent]

      decision =
        cond do
          Enum.any?(reasons, &(&1 in deny)) -> :deny
          reasons == [] -> :allow
          true -> :hold
        end

      {:ok, %{decision: decision, reasons: reasons}}
    else
      {:error, :invalid_request}
    end
  end

  def evacuation_readiness(_plan), do: {:error, :invalid_request}

  def duress_channel_profile(:overhead_speakers),
    do: %{reach: :facility, immediate: true, depends_on_personal_device: false}

  def duress_channel_profile(channel)
      when channel in [:email, :text_message, :phone_call],
      do: %{reach: :personnel, immediate: true, depends_on_personal_device: true}

  def duress_channel_profile(:national_alert_system),
    do: %{reach: :regional, immediate: true, depends_on_personal_device: true}

  def duress_channel_profile(_channel), do: nil

  def duress_readiness(%{} = system) do
    channels = Map.get(system, :channels, [])
    threats = Map.get(system, :threats_covered, [])

    cond do
      not valid_safety_booleans?(system) ->
        {:error, :invalid_request}

      not is_list(channels) or
          not Enum.all?(channels, &(not is_nil(duress_channel_profile(&1)))) ->
        {:error, :invalid_request}

      not is_list(threats) or
          not Enum.all?(
            threats,
            &(&1 in [:severe_weather, :violence_threat, :chemical_contamination])
          ) ->
        {:error, :invalid_request}

      true ->
        reasons =
          []
          |> add_if(channels == [], :duress_channel_absent)
          |> add_unless(
            :severe_weather in threats,
            :severe_weather_uncovered
          )
          |> add_unless(
            :violence_threat in threats,
            :violence_threat_uncovered
          )
          |> add_unless(
            :chemical_contamination in threats,
            :chemical_contamination_uncovered
          )
          |> add_unless(flag(system, :immediate_alert), :duress_alert_delayed)
          |> add_unless(flag(system, :tested), :duress_system_untested)

        decision =
          cond do
            :duress_channel_absent in reasons -> :deny
            reasons == [] -> :allow
            true -> :hold
          end

        {:ok, %{decision: decision, reasons: reasons}}
    end
  end

  def duress_readiness(_system), do: {:error, :invalid_request}

  def travel_safety_decision(%{} = trip) do
    risk = Map.get(trip, :destination_risk, :low)

    cond do
      risk not in [:low, :elevated, :high] ->
        {:error, :invalid_request}

      not valid_safety_booleans?(trip) ->
        {:error, :invalid_request}

      true ->
        reasons =
          []
          |> add_unless(flag(trip, :warning_consulted), :travel_warning_unconsulted)
          |> add_if(
            risk in [:elevated, :high] and not flag(trip, :warning_heeded),
            :travel_warning_ignored
          )
          |> add_if(
            flag(trip, :telecommuting) and not flag(trip, :ergonomic_workstation),
            :workstation_not_ergonomic
          )

        decision =
          cond do
            risk == :high and :travel_warning_ignored in reasons -> :deny
            reasons == [] -> :allow
            true -> :hold
          end

        {:ok, %{decision: decision, reasons: reasons}}
    end
  end

  def travel_safety_decision(_trip), do: {:error, :invalid_request}

  defp valid_safety_booleans?(record) do
    fields = [
      :personnel_safety_first,
      :primary_route,
      :secondary_route,
      :meeting_point,
      :meeting_point_signed,
      :procedure_posted,
      :posted_in_auxiliary_areas,
      :signage_high_contrast,
      :signage_colorblind_safe,
      :removable_copies,
      :safety_techniques_included,
      :drills_practiced,
      :executive_participation,
      :accounting_process,
      :cross_trained_roles,
      :immediate_alert,
      :tested,
      :warning_consulted,
      :warning_heeded,
      :telecommuting,
      :ergonomic_workstation
    ]

    Enum.all?(fields, fn field -> is_boolean(Map.get(record, field, false)) end)
  end
end
