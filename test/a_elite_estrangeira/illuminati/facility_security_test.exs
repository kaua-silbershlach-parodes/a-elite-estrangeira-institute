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
end
