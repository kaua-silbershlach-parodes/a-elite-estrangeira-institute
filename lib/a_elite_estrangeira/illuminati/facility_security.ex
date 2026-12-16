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
    :lock
  ]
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
    :accountability_logged
  ]
  @numeric_fields [:fence_height_m, :lighting_height_m, :illumination_foot_candles]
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

  defp valid_record?(%{} = record) do
    Map.get(record, :kind) in @kinds and
      Map.get(record, :gate_class, :commercial) in @gate_class and
      Map.get(record, :badge_type, :smart_card) in @badge_type and
      Map.get(record, :sensor_type, :passive_infrared) in @sensor_type and
      Map.get(record, :window_type, :laminated) in @window_type and
      Map.get(record, :lock_type, :pin_tumbler) in @lock_type and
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
    :lock_use_unaccountable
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
