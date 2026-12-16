defmodule AEliteEstrangeira.Illuminati.TrustedEvaluationTest do
  use ExUnit.Case, async: true

  alias AEliteEstrangeira.Illuminati.TrustedEvaluation

  defp trusted(overrides \\ %{}) do
    Map.merge(
      %{
        kind: :trusted_base,
        access_control_present: true,
        reference_monitor_present: true,
        kernel_included: true,
        protective_mechanisms: true,
        monitors_process_activation: true,
        monitors_execution_domain: true,
        monitors_memory: true,
        monitors_io: true,
        assumption_recorded: true,
        inventory_complete: true,
        minimized: true
      },
      overrides
    )
  end

  defp monitor(overrides \\ %{}) do
    Map.merge(
      %{
        kind: :reference_monitor,
        mediates_all_access: true,
        policy_enforced: true,
        always_enabled: true,
        monitor_evaluated: true
      },
      overrides
    )
  end

  defp domain(overrides \\ %{}) do
    Map.merge(
      %{
        kind: :domain_separation,
        separation: :rings,
        objects_protected: true,
        domain_defined: true,
        subject_objects_bounded: true
      },
      overrides
    )
  end

  defp evaluation(overrides \\ %{}) do
    Map.merge(
      %{
        kind: :evaluation_assurance,
        assurance_level: 4,
        required_level: 4,
        functionality_class: 6,
        functionality_separated: true,
        target_defined: true,
        security_target_documented: true,
        protection_profile_defined: true,
        covert_channel_analyzed: true,
        trusted_facility_managed: true,
        trusted_recovery: true,
        lifecycle_assurance: true
      },
      overrides
    )
  end

  defp architecture(overrides \\ %{}) do
    Map.merge(
      %{
        kind: :architecture_cycle,
        instruction_set: :reduced,
        bus_bounded: true,
        control_unit: true,
        arithmetic_unit: true,
        registers_bounded: true,
        fetch_phase: true,
        decode_phase: true,
        execute_phase: true,
        store_phase: true,
        clock_synchronized: true,
        interrupt_handled: true,
        task_isolation: true,
        thread_memory_documented: true,
        scheduling_governed: true
      },
      overrides
    )
  end

  defp memory(overrides \\ %{}) do
    Map.merge(
      %{
        kind: :memory_protection,
        addressing: :indexed,
        process_isolation: true,
        address_randomization: true,
        nonexecutable_stack: true,
        bounds_checked: true,
        check_use_protected: true
      },
      overrides
    )
  end

  defp virtual(overrides \\ %{}) do
    Map.merge(
      %{
        kind: :virtual_memory,
        mapping_managed: true,
        paging_bounded: true,
        page_fault_handled: true,
        sensitive_pages_locked: true,
        swap_protected: true,
        thread_addresses_isolated: true
      },
      overrides
    )
  end

  defp operating(overrides \\ %{}) do
    Map.merge(
      %{
        kind: :operating_state,
        mode: :user,
        boot_verified: true,
        kernel_protected_memory: true,
        system_call_interface: true,
        scheduler_governed: true,
        interrupt_handler: true,
        process_states_tracked: true,
        memory_managed: true,
        file_managed: true,
        io_managed: true,
        error_detection: true,
        accounting_enabled: true
      },
      overrides
    )
  end

  defp one(record) do
    {:ok, result} = TrustedEvaluation.evaluate(%{records: [record]})
    hd(result.records)
  end

  test "complete trusted base allows" do
    assert one(trusted()).decision == :allow
  end

  test "missing reference monitor denies trusted base" do
    result = one(trusted(%{reference_monitor_present: false}))
    assert result.decision == :deny
    assert :reference_monitor_absent in result.reasons
  end

  test "unrecorded assumption holds trusted base" do
    assert one(trusted(%{assumption_recorded: false})).decision == :hold
  end

  test "bypassable monitor denies" do
    result = one(monitor(%{bypass_possible: true}))
    assert result.decision == :deny
    assert :monitor_bypassable in result.reasons
  end

  test "disableable monitor denies" do
    assert one(monitor(%{disable_possible: true})).decision == :deny
  end

  test "unmediated access denies" do
    assert one(monitor(%{mediates_all_access: false})).decision == :deny
  end

  test "ring separation allows" do
    assert one(domain()).decision == :allow
  end

  test "no separation denies" do
    assert one(domain(%{separation: :none})).decision == :deny
  end

  test "unmediated cross domain flow denies" do
    result = one(domain(%{cross_domain_flow: true}))
    assert result.decision == :deny
    assert :cross_domain_unmediated in result.reasons
  end

  test "mediated cross domain flow allows" do
    assert one(domain(%{cross_domain_flow: true, crossing_mediated: true})).decision == :allow
  end

  test "assurance at required level allows" do
    assert one(evaluation()).decision == :allow
  end

  test "assurance below required denies" do
    result = one(evaluation(%{assurance_level: 2, required_level: 5}))
    assert result.decision == :deny
    assert :assurance_below_required in result.reasons
  end

  test "mixed functionality and assurance holds" do
    assert one(evaluation(%{functionality_separated: false})).decision == :hold
  end

  test "complete architecture cycle allows" do
    assert one(architecture()).decision == :allow
  end

  test "missing decode holds architecture" do
    result = one(architecture(%{decode_phase: false}))
    assert result.decision == :hold
    assert :decode_missing in result.reasons
  end

  test "executable stack denies memory protection" do
    assert one(memory(%{nonexecutable_stack: false})).decision == :deny
  end

  test "predictable addresses hold memory protection" do
    assert one(memory(%{address_randomization: false})).decision == :hold
  end

  test "swappable sensitive pages deny virtual memory" do
    assert one(virtual(%{sensitive_pages_locked: false})).decision == :deny
  end

  test "complete virtual memory allows" do
    assert one(virtual()).decision == :allow
  end

  test "user mode without system calls denies" do
    assert one(operating(%{system_call_interface: false})).decision == :deny
  end

  test "privileged mode allows without user interface flag" do
    assert one(operating(%{mode: :privileged, system_call_interface: false})).decision == :allow
  end

  test "unverified boot denies operating state" do
    assert one(operating(%{boot_verified: false})).decision == :deny
  end

  test "summary counts decisions privileged and assured" do
    {:ok, result} =
      TrustedEvaluation.evaluate(%{
        records: [
          trusted(),
          evaluation(),
          operating(%{mode: :privileged}),
          monitor(%{bypass_possible: true})
        ]
      })

    assert result.summary.total == 4
    assert result.summary.allowed == 3
    assert result.summary.denied == 1
    assert result.summary.privileged == 1
    assert result.summary.assured == 1
  end

  test "invalid requests are rejected" do
    assert TrustedEvaluation.evaluate(%{records: []}) == {:error, :invalid_request}

    assert TrustedEvaluation.evaluate(%{records: [%{kind: :unknown}]}) ==
             {:error, :invalid_request}

    assert TrustedEvaluation.evaluate(%{records: [evaluation(%{assurance_level: 8})]}) ==
             {:error, :invalid_request}

    assert TrustedEvaluation.evaluate(%{}) == {:error, :invalid_request}
    assert TrustedEvaluation.evaluate(:nope) == {:error, :invalid_request}
  end
end
