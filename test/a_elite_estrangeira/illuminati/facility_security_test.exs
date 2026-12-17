defmodule AEliteEstrangeira.Illuminati.FacilitySecurityTest do
  use ExUnit.Case, async: true

  alias AEliteEstrangeira.Illuminati.FacilitySecurity

  defp evaluate(records), do: FacilitySecurity.evaluate(%{records: records})

  test "determined intruder fence allows and is preferred" do
    assert {:ok, %{records: [%{decision: :allow, status: :preferred}]}} =
             evaluate([
               %{
                 kind: :perimeter_fence,
                 fence_height_m: 2.4,
                 barbed_strands: true,
                 access_controlled: true,
                 human_safety_reviewed: true
               }
             ])
  end

  test "low fence denies" do
    assert {:ok, %{records: [%{decision: :deny, reasons: reasons}]}} =
             evaluate([%{kind: :perimeter_fence, fence_height_m: 0.5}])

    assert :fence_below_deterrence in reasons
  end

  test "controlled monitored gate allows" do
    assert {:ok, %{records: [%{decision: :allow}]}} =
             evaluate([
               %{
                 kind: :gate,
                 gate_class: :restricted,
                 access_controlled: true,
                 monitored_alarmed: true,
                 human_safety_reviewed: true
               }
             ])
  end

  test "complete mantrap allows" do
    assert {:ok, %{records: [%{decision: :allow}]}} =
             evaluate([
               %{
                 kind: :mantrap,
                 two_doors: true,
                 confines_until_identified: true,
                 identity_verified: true,
                 released_by_operator: true
               }
             ])
  end

  test "single door mantrap denies" do
    assert {:ok, %{records: [%{decision: :deny, reasons: reasons}]}} =
             evaluate([%{kind: :mantrap, identity_verified: true}])

    assert :mantrap_single_door in reasons
  end

  test "defined restricted area allows" do
    assert {:ok, %{records: [%{decision: :allow}]}} =
             evaluate([
               %{
                 kind: :restricted_area,
                 perimeter_defined: true,
                 zones_separated: true,
                 deterrence_placed: true,
                 detection_placed: true,
                 escort_procedure: true,
                 personnel_safety_first: true
               }
             ])
  end

  test "deterrent signs and consequence allow" do
    assert {:ok, %{records: [%{decision: :allow}]}} =
             evaluate([%{kind: :deterrent, signs_posted: true, consequence_visible: true}])
  end

  test "trained redundant guard post allows" do
    assert {:ok, %{records: [%{decision: :allow}]}} =
             evaluate([
               %{
                 kind: :guard_post,
                 trained: true,
                 clear_orders: true,
                 redundancy_planned: true,
                 rest_scheduled: true,
                 screened: true
               }
             ])
  end

  test "untrained guards deny" do
    assert {:ok, %{records: [%{decision: :deny, reasons: reasons}]}} =
             evaluate([%{kind: :guard_post}])

    assert :guards_untrained in reasons
  end

  test "enclosed warned dog perimeter allows" do
    assert {:ok, %{records: [%{decision: :allow}]}} =
             evaluate([
               %{
                 kind: :guard_dog,
                 enclosed_perimeter: true,
                 warnings_posted: true,
                 liability_covered: true
               }
             ])
  end

  test "verified logged badge with second factor allows" do
    assert {:ok, %{records: [%{decision: :allow}]}} =
             evaluate([
               %{
                 kind: :badge,
                 badge_type: :smart_card,
                 verified_by_guard_or_reader: true,
                 ingress_egress_logged: true,
                 lost_card_disableable: true,
                 second_factor_sensitive: true
               }
             ])
  end

  test "unverified badge denies" do
    assert {:ok, %{records: [%{decision: :deny, reasons: reasons}]}} =
             evaluate([%{kind: :badge, badge_type: :photo}])

    assert :badge_unverified in reasons
  end

  test "adequate lighting allows" do
    assert {:ok, %{records: [%{decision: :allow}]}} =
             evaluate([
               %{
                 kind: :lighting,
                 critical_areas_lit: true,
                 lighting_height_m: 2.4,
                 illumination_foot_candles: 2,
                 standby_lighting: true,
                 hiding_places_cleared: true
               }
             ])
  end

  test "layered sensors with response allow" do
    assert {:ok, %{records: [%{decision: :allow}]}} =
             evaluate([
               %{
                 kind: :motion_sensor,
                 sensor_type: :passive_infrared,
                 layered_technologies: true,
                 alarm_response_defined: true,
                 detection_placed: true
               }
             ])
  end

  test "reviewed site selection allows" do
    assert {:ok, %{records: [%{decision: :allow}]}} =
             evaluate([
               %{
                 kind: :site_selection,
                 visibility_reviewed: true,
                 markings_minimised: true,
                 hazards_reviewed: true,
                 crime_reviewed: true,
                 disaster_reviewed: true,
                 transport_reviewed: true,
                 shared_tenancy_reviewed: true,
                 emergency_services_near: true
               }
             ])
  end

  test "standards based facility design allows" do
    assert {:ok, %{records: [%{decision: :allow}]}} =
             evaluate([
               %{
                 kind: :facility_design,
                 construction_standards_met: true,
                 fire_rated: true,
                 slab_loading_checked: true,
                 raised_floor_grounded: true,
                 slab_to_slab_walls: true
               }
             ])
  end

  test "enclosed area assessed in every dimension allows" do
    assert {:ok, %{records: [%{decision: :allow}]}} =
             evaluate([
               %{
                 kind: :enclosed_area,
                 floor_assessed: true,
                 wall_assessed: true,
                 ceiling_assessed: true,
                 openings_assessed: true,
                 slab_to_slab_walls: true
               }
             ])
  end

  test "secure egress door allows" do
    assert {:ok, %{records: [%{decision: :allow}]}} =
             evaluate([
               %{
                 kind: :door,
                 hinges_secure_side: true,
                 egress_unblocked: true,
                 egress_marked: true,
                 fire_rated: true,
                 monitored_alarmed: true,
                 solid_core: true,
                 panic_hardware: true
               }
             ])
  end

  test "blocked egress denies" do
    assert {:ok, %{records: [%{decision: :deny, reasons: reasons}]}} =
             evaluate([%{kind: :door, hinges_secure_side: true}])

    assert :egress_blocked in reasons
  end

  test "laminated monitored window allows and plain holds" do
    assert {:ok, %{records: [%{decision: :allow}, %{decision: :hold, status: :legacy}]}} =
             evaluate([
               %{kind: :window, window_type: :laminated, monitored_alarmed: true},
               %{kind: :window, window_type: :plain, monitored_alarmed: true}
             ])
  end

  test "individual accountable smart lock allows and is preferred" do
    assert {:ok, %{records: [%{decision: :allow, status: :preferred}]}} =
             evaluate([
               %{
                 kind: :lock,
                 lock_type: :smart_card_passcode,
                 individual_credential: true,
                 accountability_logged: true,
                 copying_controlled: true,
                 distribution_controlled: true,
                 rekeying_planned: true
               }
             ])
  end

  test "shared combination lock denies without accountability" do
    assert {:ok, %{records: [%{decision: :deny, reasons: reasons}]}} =
             evaluate([%{kind: :lock, lock_type: :combination}])

    assert :lock_credential_shared in reasons
    assert :lock_use_unaccountable in reasons
  end

  test "weak warded lock denies as legacy" do
    assert {:ok, %{records: [%{decision: :deny, status: :legacy}]}} =
             evaluate([
               %{
                 kind: :lock,
                 lock_type: :warded,
                 individual_credential: true,
                 accountability_logged: true,
                 copying_controlled: true,
                 distribution_controlled: true,
                 rekeying_planned: true
               }
             ])
  end

  test "invalid requests are rejected" do
    assert {:error, :invalid_request} = FacilitySecurity.evaluate(%{records: []})
    assert {:error, :invalid_request} = evaluate([%{kind: :unknown}])
    assert {:error, :invalid_request} = evaluate([%{kind: :lock, lock_type: :unknown}])
    assert {:error, :invalid_request} = evaluate([%{kind: :perimeter_fence, fence_height_m: -1}])
  end

  test "catalogues expose fence levels and gate classes" do
    assert FacilitySecurity.fence_levels() == [
             :casual_deterrence,
             :climb_resistant,
             :determined_intruder
           ]

    assert FacilitySecurity.gate_classes() == [
             :residential,
             :commercial,
             :industrial,
             :restricted
           ]
  end

  test "locked managed wiring closet allows" do
    assert {:ok, %{records: [%{decision: :allow}]}} =
             evaluate([
               %{
                 kind: :wiring_closet,
                 closet_locked: true,
                 cables_managed: true,
                 cable_trays_used: true,
                 power_data_separated: true,
                 access_controlled: true
               }
             ])
  end

  test "unlocked intermingled wiring closet denies" do
    assert {:ok, %{records: [%{decision: :deny, reasons: reasons}]}} =
             evaluate([%{kind: :wiring_closet}])

    assert :wiring_closet_unlocked in reasons
    assert :power_data_intermingled in reasons
  end

  test "controlled shared demarcation point allows" do
    assert {:ok, %{records: [%{decision: :allow}]}} =
             evaluate([
               %{
                 kind: :demarcation_point,
                 demarc_access_controlled: true,
                 shared_demarc_reviewed: true,
                 closet_locked: true,
                 monitored_alarmed: true
               }
             ])
  end

  test "uncontrolled demarcation point denies" do
    assert {:ok, %{records: [%{decision: :deny, reasons: reasons}]}} =
             evaluate([%{kind: :demarcation_point}])

    assert :demarc_uncontrolled in reasons
  end

  test "slab to slab fire rated server room allows and is preferred" do
    assert {:ok, %{records: [%{decision: :allow, status: :preferred}]}} =
             evaluate([
               %{
                 kind: :server_room,
                 dimensions_equally_secure: true,
                 fire_rating_hours: 1,
                 slab_to_slab_walls: true,
                 walls_cut_resistant: true,
                 access_controlled: true,
                 egress_unblocked: true
               }
             ])
  end

  test "weak server room denies" do
    assert {:ok, %{records: [%{decision: :deny, reasons: reasons}]}} =
             evaluate([%{kind: :server_room, fire_rating_hours: 0}])

    assert :server_room_fire_rating_low in reasons
    assert :server_room_walls_not_slab_to_slab in reasons
  end

  test "encrypted offsite media in separate disaster zone allows and is preferred" do
    assert {:ok, %{records: [%{decision: :allow, status: :preferred}]}} =
             evaluate([
               %{
                 kind: :media_storage,
                 media_offsite: true,
                 media_encrypted: true,
                 rotation_procedure_strict: true,
                 carrier_bonded_insured: true,
                 separate_disaster_zone: true,
                 informal_storage_prohibited: true
               }
             ])
  end

  test "unencrypted informal media storage denies" do
    assert {:ok, %{records: [%{decision: :deny, reasons: reasons}]}} =
             evaluate([%{kind: :media_storage}])

    assert :media_not_encrypted in reasons
    assert :media_informal_storage in reasons
  end

  test "complete computer lockdown allows" do
    assert {:ok, %{records: [%{decision: :allow}]}} =
             evaluate([
               %{
                 kind: :computer_lockdown,
                 protected_location: true,
                 tamper_seals: true,
                 removable_media_disabled: true,
                 external_ports_disabled: true,
                 port_controls: true,
                 switch_controls: true,
                 idle_screen_locked: true,
                 least_privilege_applied: true,
                 physical_layer_verified: true
               }
             ])
  end

  test "assumed secure physical layer denies" do
    assert {:ok, %{records: [%{decision: :deny, reasons: reasons}]}} =
             evaluate([%{kind: :computer_lockdown}])

    assert :physical_layer_assumed_secure in reasons
    assert :external_ports_enabled in reasons
  end

  test "assessed risk based physical threat with life safety allows" do
    assert {:ok, %{records: [%{decision: :allow}]}} =
             evaluate([
               %{
                 kind: :physical_threat,
                 threat_type: :smoke_fire,
                 threat_assessed: true,
                 life_safety_planned: true,
                 risk_based: true,
                 critical_assets_focused: true,
                 safety_balanced: true,
                 joint_ownership: true,
                 evacuation_planned: true
               }
             ])
  end

  test "unplanned life safety denies" do
    assert {:ok, %{records: [%{decision: :deny, reasons: reasons}]}} =
             evaluate([%{kind: :physical_threat, threat_type: :earthquake}])

    assert :life_safety_unplanned in reasons
  end

  test "assessed reinforced structural event allows" do
    assert {:ok, %{records: [%{decision: :allow}]}} =
             evaluate([
               %{
                 kind: :structural_event,
                 structural_assessment_done: true,
                 reinforcement_planned: true,
                 evacuation_planned: true,
                 life_safety_planned: true
               }
             ])
  end

  test "detected pumped flood control allows" do
    assert {:ok, %{records: [%{decision: :allow}]}} =
             evaluate([
               %{
                 kind: :flood_control,
                 moisture_detectors: true,
                 humidity_detectors: true,
                 warning_sources_monitored: true,
                 pumps_installed: true,
                 evacuation_planned: true
               }
             ])
  end

  test "dedicated monitored hvac allows" do
    assert {:ok, %{records: [%{decision: :allow}]}} =
             evaluate([
               %{
                 kind: :hvac,
                 hvac_dedicated: true,
                 hvac_controllable: true,
                 independent_power: true,
                 emergency_shutoff: true,
                 positive_pressure: true,
                 air_intakes_protected: true,
                 environment_monitored: true,
                 shutoff_valves: true,
                 positive_drains: true,
                 closed_loop_cooling: true
               }
             ])
  end

  test "unprotected hvac intakes deny" do
    assert {:ok, %{records: [%{decision: :deny, reasons: reasons}]}} =
             evaluate([%{kind: :hvac}])

    assert :air_intakes_unprotected in reasons
    assert :hvac_shutoff_absent in reasons
  end

  test "optimal temperature and humidity allow" do
    assert {:ok, %{records: [%{decision: :allow}]}} =
             evaluate([
               %{
                 kind: :environmental_conditions,
                 temperature_c: 22,
                 humidity_percent: 50,
                 grounding_verified: true,
                 antistatic_flooring: true,
                 antistatic_mats: true,
                 environment_monitored: true
               }
             ])
  end

  test "dry hot conditions hold with static risk" do
    assert {:ok, %{records: [%{decision: :hold, reasons: reasons}]}} =
             evaluate([
               %{
                 kind: :environmental_conditions,
                 temperature_c: 30,
                 humidity_percent: 20,
                 grounding_verified: true,
                 antistatic_flooring: true,
                 antistatic_mats: true,
                 environment_monitored: true
               }
             ])

    assert :temperature_out_of_range in reasons
    assert :static_risk_high in reasons
  end

  test "filtered controlled air quality allows" do
    assert {:ok, %{records: [%{decision: :allow}]}} =
             evaluate([
               %{
                 kind: :air_quality,
                 particulates_controlled: true,
                 corrosive_gases_controlled: true,
                 air_filtered: true,
                 positive_pressure: true,
                 environment_monitored: true
               }
             ])
  end

  test "conditioned shielded power with backup allows" do
    assert {:ok, %{records: [%{decision: :allow}]}} =
             evaluate([
               %{
                 kind: :electrical_power,
                 power_event: :blackout,
                 shielding_installed: true,
                 grounding_verified: true,
                 power_conditioned: true,
                 cables_routed_safely: true,
                 power_data_separated: true,
                 backup_power_ready: true,
                 environment_monitored: true
               }
             ])
  end

  test "power without backup denies" do
    assert {:ok, %{records: [%{decision: :deny, reasons: reasons}]}} =
             evaluate([%{kind: :electrical_power, power_event: :surge}])

    assert :backup_power_absent in reasons
  end

  test "invalid threat and power values are rejected" do
    assert {:error, :invalid_request} =
             evaluate([%{kind: :physical_threat, threat_type: :unknown}])

    assert {:error, :invalid_request} =
             evaluate([%{kind: :electrical_power, power_event: :unknown}])
  end

  test "catalogues expose physical threats and power events" do
    assert :earthquake in FacilitySecurity.physical_threats()
    assert :sabotage in FacilitySecurity.physical_threats()

    assert FacilitySecurity.power_events() == [
             :fault,
             :sag,
             :brownout,
             :blackout,
             :spike,
             :surge,
             :transient,
             :noise
           ]
  end

  test "linked tested fire detection allows" do
    assert {:ok, %{records: [%{decision: :allow}]}} =
             evaluate([
               %{
                 kind: :fire_detection,
                 fire_detector: :optical_smoke,
                 detector_tested: true,
                 alarm_audible_visible: true,
                 remote_alert_linked: true,
                 suppression_linked: true,
                 zone_identified: true
               }
             ])
  end

  test "detection without suppression denies" do
    assert {:ok, %{records: [%{decision: :deny, reasons: reasons}]}} =
             evaluate([%{kind: :fire_detection, fire_detector: :heat, detector_tested: true}])

    assert :detection_without_suppression in reasons
  end

  test "matched electrical suppression allows and water denies" do
    base = %{
      kind: :fire_suppression,
      fire_class: :electrical,
      agent_matches_fire_class: true,
      occupant_safety_reviewed: true,
      equipment_damage_reviewed: true,
      life_safety_planned: true
    }

    assert {:ok, %{records: [%{decision: :allow}]}} =
             evaluate([Map.put(base, :suppression_agent, :clean_gas)])

    assert {:ok, %{records: [%{decision: :deny, reasons: reasons}]}} =
             evaluate([Map.put(base, :suppression_agent, :water)])

    assert :water_on_wrong_fire_class in reasons
  end

  test "metal fire needs dry powder and legacy gas is legacy" do
    assert {:ok, %{records: [%{decision: :allow}]}} =
             evaluate([
               %{
                 kind: :fire_suppression,
                 fire_class: :combustible_metal,
                 suppression_agent: :dry_powder,
                 agent_matches_fire_class: true,
                 occupant_safety_reviewed: true,
                 equipment_damage_reviewed: true,
                 life_safety_planned: true
               }
             ])

    assert {:ok, %{records: [%{status: :legacy, decision: :deny}]}} =
             evaluate([
               %{
                 kind: :fire_suppression,
                 fire_class: :electrical,
                 suppression_agent: :legacy_gas,
                 agent_matches_fire_class: true,
                 occupant_safety_reviewed: true,
                 equipment_damage_reviewed: true,
                 life_safety_planned: true
               }
             ])
  end

  test "pre action zoned delayed suppression allows" do
    assert {:ok, %{records: [%{decision: :allow, status: :preferred}]}} =
             evaluate([
               %{
                 kind: :suppression_system,
                 suppression_system: :pre_action,
                 zone_identified: true,
                 release_delayed: true,
                 hvac_shutdown_before_release: true,
                 evacuation_window: true,
                 false_alarm_abort: true,
                 manual_intervention_window: true
               }
             ])
  end

  test "deluge and immediate release hold" do
    assert {:ok, %{records: [%{decision: :hold, reasons: reasons}]}} =
             evaluate([%{kind: :suppression_system, suppression_system: :deluge}])

    assert :deluge_excessive_for_electronics in reasons
    assert :suppression_release_immediate in reasons
  end

  test "inspected reachable extinguisher allows and distant holds" do
    base = %{
      kind: :portable_extinguisher,
      extinguisher_marked: true,
      extinguisher_unobstructed: true,
      extinguisher_inspected: true,
      extinguisher_reachable: true,
      agent_matches_fire_class: true
    }

    assert {:ok, %{records: [%{decision: :allow}]}} =
             evaluate([Map.put(base, :extinguisher_distance_feet, 40)])

    assert {:ok, %{records: [%{decision: :hold, reasons: reasons}]}} =
             evaluate([Map.put(base, :extinguisher_distance_feet, 80)])

    assert :extinguisher_too_far in reasons
  end

  test "breathable total flooding gas allows and unbreathable denies" do
    base = %{
      kind: :gas_suppression,
      suppression_agent: :clean_gas,
      gas_fully_mixed: true,
      gas_total_flooding: true,
      occupant_safety_reviewed: true,
      evacuation_window: true,
      gas_breathable_limit_percent: 10
    }

    assert {:ok, %{records: [%{decision: :allow}]}} =
             evaluate([Map.put(base, :gas_concentration_percent, 7)])

    assert {:ok, %{records: [%{decision: :deny, reasons: reasons}]}} =
             evaluate([Map.put(base, :gas_concentration_percent, 12)])

    assert :gas_concentration_unbreathable in reasons
  end

  test "fire catalogues and invalid values" do
    assert :flame in FacilitySecurity.fire_detectors()
    assert :electrical in FacilitySecurity.fire_classes()
    assert :clean_gas in FacilitySecurity.suppression_agents()
    assert :pre_action in FacilitySecurity.suppression_systems()

    assert {:error, :invalid_request} =
             evaluate([%{kind: :fire_detection, fire_detector: :unknown}])
  end

  test "personnel safety outranks every other objective" do
    assert FacilitySecurity.safety_priority_order() == [
             :personnel_safety,
             :authorized_access,
             :equipment_protection,
             :information_protection,
             :availability
           ]
  end

  test "evacuation roles sweep, account and report" do
    assert FacilitySecurity.evacuation_role_profile(:safety_warden).exit_order == :last_out

    assert FacilitySecurity.evacuation_role_profile(:meeting_point_leader).duty ==
             :account_for_personnel

    assert FacilitySecurity.evacuation_role_profile(:employee).follows_warden
    assert FacilitySecurity.evacuation_role_profile(:guess) == nil
  end

  test "complete evacuation plan allows" do
    assert {:ok, %{decision: :allow, reasons: []}} =
             FacilitySecurity.evacuation_readiness(%{
               personnel_safety_first: true,
               primary_route: true,
               secondary_route: true,
               meeting_point: true,
               meeting_point_signed: true,
               procedure_posted: true,
               posted_in_auxiliary_areas: true,
               signage_high_contrast: true,
               signage_colorblind_safe: true,
               removable_copies: true,
               safety_techniques_included: true,
               drills_practiced: true,
               executive_participation: true,
               accounting_process: true,
               cross_trained_roles: true
             })
  end

  test "evacuation without safety first or meeting point denies" do
    assert {:ok, %{decision: :deny, reasons: reasons}} =
             FacilitySecurity.evacuation_readiness(%{primary_route: true})

    assert :personnel_safety_not_first in reasons
    assert :meeting_point_absent in reasons
    assert :evacuation_unpracticed in reasons
  end

  test "duress system covers weather violence and chemical threats" do
    assert {:ok, %{decision: :allow, reasons: []}} =
             FacilitySecurity.duress_readiness(%{
               channels: [:overhead_speakers, :text_message],
               threats_covered: [:severe_weather, :violence_threat, :chemical_contamination],
               immediate_alert: true,
               tested: true
             })

    assert {:ok, %{decision: :deny, reasons: reasons}} =
             FacilitySecurity.duress_readiness(%{})

    assert :duress_channel_absent in reasons
    assert FacilitySecurity.duress_channel_profile(:national_alert_system).reach == :regional
    assert FacilitySecurity.duress_channel_profile(:guess) == nil
  end

  test "travel warnings are consulted and heeded" do
    assert {:ok, %{decision: :allow}} =
             FacilitySecurity.travel_safety_decision(%{
               destination_risk: :high,
               warning_consulted: true,
               warning_heeded: true
             })

    assert {:ok, %{decision: :deny, reasons: reasons}} =
             FacilitySecurity.travel_safety_decision(%{destination_risk: :high})

    assert :travel_warning_ignored in reasons

    assert {:ok, %{decision: :hold, reasons: [:workstation_not_ergonomic]}} =
             FacilitySecurity.travel_safety_decision(%{
               warning_consulted: true,
               telecommuting: true
             })

    assert FacilitySecurity.travel_safety_decision(%{destination_risk: :guess}) ==
             {:error, :invalid_request}
  end
end
