defmodule AEliteEstrangeira.Illuminati.TrustedEvaluation do
  @moduledoc """
  Deterministic trusted base, reference monitor, domain
  separation, evaluation assurance, architecture cycle,
  memory protection and operating state decision.

  The trusted base is only the security relevant part of a
  system: access control, the reference monitor, the kernel
  and protective mechanisms that watch process activation,
  execution domain switching, memory protection and input
  and output. It is inventoried, minimized and assumed
  secure only as a recorded assumption, because a system
  cannot be secure over an insecure base.

  The reference monitor mediates every subject access to an
  object, enforces policy, stays always enabled and can
  never be disabled or bypassed. Domain separation protects
  objects by bounding the set a subject can reach, through
  execution rings, base address registers or segmentation.

  Evaluation separates functionality from assurance: what a
  system does is scored apart from how strongly that is
  proven, from minimal and discretionary protection up to
  labeled, structured, security domain and verified design,
  and from general description through configuration and
  process control, source analysis, formal policy model and
  vulnerability analysis to formal specification. Assurance
  levels rise from functionally tested to formally verified,
  against a defined target, a documented security target and
  a protection profile for the product category, with covert
  channel analysis, trusted facility management, trusted
  recovery and lifecycle assurance. Functionality classes
  name high integrity, high availability, high confidentiality
  and their combinations for databases, communications and
  data networks.

  Architecture is read as attack surface and as operation:
  bus, control and arithmetic units, registers, memory, disk
  and network interact, instructions move through fetch,
  decode, execute and store under clock synchronization,
  interrupts are handled, complex and reduced instruction
  sets trade flexibility against simplicity, and multitasking,
  multithreading and multiprocessing keep heavy and light
  processes apart under symmetric or asymmetric scheduling.

  Memory protection isolates processes, randomizes addresses
  so injected code cannot be located reliably, and marks the
  stack non executable. Virtual memory maps virtual to
  physical addresses, bounds paging, handles page faults and
  locks sensitive pages out of swap. Addressing modes stay
  bounds checked and free of check to use races. The
  operating system boots verified, keeps the kernel in
  protected privileged memory, admits user applications only
  through system calls, and governs scheduling, interrupts,
  process states, memory, files, input and output, error
  detection and accounting. Counts stay integers.
  """

  @kinds [
    :trusted_base,
    :reference_monitor,
    :domain_separation,
    :evaluation_assurance,
    :architecture_cycle,
    :memory_protection,
    :virtual_memory,
    :operating_state
  ]
  @separations [:rings, :base_register, :segmentation, :none]
  @instruction_sets [:complex, :reduced]
  @addressing [:direct, :indirect, :register_direct, :register_indirect, :indexed]
  @modes [:user, :privileged]
  @boolean_fields [
    :access_control_present,
    :reference_monitor_present,
    :kernel_included,
    :protective_mechanisms,
    :monitors_process_activation,
    :monitors_execution_domain,
    :monitors_memory,
    :monitors_io,
    :assumption_recorded,
    :inventory_complete,
    :minimized,
    :mediates_all_access,
    :policy_enforced,
    :always_enabled,
    :bypass_possible,
    :disable_possible,
    :monitor_evaluated,
    :objects_protected,
    :domain_defined,
    :subject_objects_bounded,
    :cross_domain_flow,
    :crossing_mediated,
    :target_defined,
    :security_target_documented,
    :protection_profile_defined,
    :covert_channel_analyzed,
    :trusted_facility_managed,
    :trusted_recovery,
    :lifecycle_assurance,
    :functionality_separated,
    :bus_bounded,
    :control_unit,
    :arithmetic_unit,
    :registers_bounded,
    :fetch_phase,
    :decode_phase,
    :execute_phase,
    :store_phase,
    :clock_synchronized,
    :interrupt_handled,
    :task_isolation,
    :thread_memory_documented,
    :scheduling_governed,
    :process_isolation,
    :address_randomization,
    :nonexecutable_stack,
    :bounds_checked,
    :check_use_protected,
    :mapping_managed,
    :paging_bounded,
    :page_fault_handled,
    :sensitive_pages_locked,
    :swap_protected,
    :thread_addresses_isolated,
    :boot_verified,
    :kernel_protected_memory,
    :system_call_interface,
    :scheduler_governed,
    :interrupt_handler,
    :process_states_tracked,
    :memory_managed,
    :file_managed,
    :io_managed,
    :accounting_enabled,
    :error_detection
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
           privileged: Enum.count(evaluated, &(&1.mode == :privileged)),
           assured: Enum.count(evaluated, &(&1.assurance_level >= 4))
         }
       }}
    else
      _ -> {:error, :invalid_request}
    end
  end

  def evaluate(_request), do: {:error, :invalid_request}

  defp valid_record?(%{} = record) do
    Map.get(record, :kind) in @kinds and
      Map.get(record, :separation, :rings) in @separations and
      Map.get(record, :instruction_set, :complex) in @instruction_sets and
      Map.get(record, :addressing, :direct) in @addressing and
      Map.get(record, :mode, :user) in @modes and
      level?(Map.get(record, :assurance_level, 0), 7) and
      level?(Map.get(record, :required_level, 0), 7) and
      level?(Map.get(record, :functionality_class, 0), 10) and
      Enum.all?(@boolean_fields, fn field -> is_boolean(Map.get(record, field, false)) end)
  end

  defp valid_record?(_record), do: false
  defp level?(value, max), do: is_integer(value) and value >= 0 and value <= max
  defp flag(record, field), do: Map.get(record, field, false)

  defp evaluate_record(record) do
    reasons =
      []
      |> trusted_reasons(record)
      |> monitor_reasons(record)
      |> domain_reasons(record)
      |> evaluation_reasons(record)
      |> architecture_reasons(record)
      |> memory_reasons(record)
      |> virtual_reasons(record)
      |> operating_reasons(record)

    %{
      kind: record.kind,
      mode: Map.get(record, :mode, :user),
      assurance_level: Map.get(record, :assurance_level, 0),
      decision: decide(reasons),
      reasons: reasons,
      score: max(0, 100 - 10 * length(reasons))
    }
  end

  defp trusted_reasons(reasons, %{kind: :trusted_base} = record) do
    reasons
    |> add_unless(flag(record, :access_control_present), :access_control_absent)
    |> add_unless(flag(record, :reference_monitor_present), :reference_monitor_absent)
    |> add_unless(flag(record, :kernel_included), :kernel_outside_base)
    |> add_unless(flag(record, :protective_mechanisms), :protection_absent)
    |> add_unless(flag(record, :monitors_process_activation), :activation_unmonitored)
    |> add_unless(flag(record, :monitors_execution_domain), :domain_switch_unmonitored)
    |> add_unless(flag(record, :monitors_memory), :memory_unmonitored)
    |> add_unless(flag(record, :monitors_io), :io_unmonitored)
    |> add_unless(flag(record, :assumption_recorded), :assumption_unrecorded)
    |> add_unless(flag(record, :inventory_complete), :inventory_incomplete)
    |> add_unless(flag(record, :minimized), :base_not_minimized)
  end

  defp trusted_reasons(reasons, _record), do: reasons

  defp monitor_reasons(reasons, %{kind: :reference_monitor} = record) do
    reasons
    |> add_unless(flag(record, :mediates_all_access), :access_unmediated)
    |> add_unless(flag(record, :policy_enforced), :policy_unenforced)
    |> add_unless(flag(record, :always_enabled), :monitor_not_always_on)
    |> add_if(flag(record, :bypass_possible), :monitor_bypassable)
    |> add_if(flag(record, :disable_possible), :monitor_disableable)
    |> add_unless(flag(record, :monitor_evaluated), :monitor_unevaluated)
  end

  defp monitor_reasons(reasons, _record), do: reasons

  defp domain_reasons(reasons, %{kind: :domain_separation} = record) do
    reasons
    |> add_if(Map.get(record, :separation, :rings) == :none, :separation_absent)
    |> add_unless(flag(record, :objects_protected), :objects_unprotected)
    |> add_unless(flag(record, :domain_defined), :domain_undefined)
    |> add_unless(flag(record, :subject_objects_bounded), :subject_reach_unbounded)
    |> add_if(
      flag(record, :cross_domain_flow) and not flag(record, :crossing_mediated),
      :cross_domain_unmediated
    )
  end

  defp domain_reasons(reasons, _record), do: reasons

  defp evaluation_reasons(reasons, %{kind: :evaluation_assurance} = record) do
    reasons
    |> add_if(
      Map.get(record, :assurance_level, 0) < Map.get(record, :required_level, 0),
      :assurance_below_required
    )
    |> add_unless(flag(record, :functionality_separated), :functionality_assurance_mixed)
    |> add_unless(flag(record, :target_defined), :target_undefined)
    |> add_unless(flag(record, :security_target_documented), :security_target_undocumented)
    |> add_unless(flag(record, :protection_profile_defined), :profile_undefined)
    |> add_unless(flag(record, :covert_channel_analyzed), :covert_channel_unanalyzed)
    |> add_unless(flag(record, :trusted_facility_managed), :facility_untrusted)
    |> add_unless(flag(record, :trusted_recovery), :recovery_untrusted)
    |> add_unless(flag(record, :lifecycle_assurance), :lifecycle_unassured)
  end

  defp evaluation_reasons(reasons, _record), do: reasons

  defp architecture_reasons(reasons, %{kind: :architecture_cycle} = record) do
    reasons
    |> add_unless(flag(record, :bus_bounded), :bus_unbounded)
    |> add_unless(flag(record, :control_unit), :control_unit_absent)
    |> add_unless(flag(record, :arithmetic_unit), :arithmetic_unit_absent)
    |> add_unless(flag(record, :registers_bounded), :registers_unbounded)
    |> add_unless(flag(record, :fetch_phase), :fetch_missing)
    |> add_unless(flag(record, :decode_phase), :decode_missing)
    |> add_unless(flag(record, :execute_phase), :execute_missing)
    |> add_unless(flag(record, :store_phase), :store_missing)
    |> add_unless(flag(record, :clock_synchronized), :clock_unsynchronized)
    |> add_unless(flag(record, :interrupt_handled), :interrupt_unhandled)
    |> add_unless(flag(record, :task_isolation), :tasks_not_isolated)
    |> add_unless(flag(record, :thread_memory_documented), :thread_memory_undocumented)
    |> add_unless(flag(record, :scheduling_governed), :scheduling_ungoverned)
  end

  defp architecture_reasons(reasons, _record), do: reasons

  defp memory_reasons(reasons, %{kind: :memory_protection} = record) do
    reasons
    |> add_unless(flag(record, :process_isolation), :process_not_isolated)
    |> add_unless(flag(record, :address_randomization), :addresses_predictable)
    |> add_unless(flag(record, :nonexecutable_stack), :stack_executable)
    |> add_unless(flag(record, :bounds_checked), :addressing_unbounded)
    |> add_unless(flag(record, :check_use_protected), :check_use_race)
  end

  defp memory_reasons(reasons, _record), do: reasons

  defp virtual_reasons(reasons, %{kind: :virtual_memory} = record) do
    reasons
    |> add_unless(flag(record, :mapping_managed), :mapping_unmanaged)
    |> add_unless(flag(record, :paging_bounded), :paging_unbounded)
    |> add_unless(flag(record, :page_fault_handled), :page_fault_unhandled)
    |> add_unless(flag(record, :sensitive_pages_locked), :sensitive_pages_swappable)
    |> add_unless(flag(record, :swap_protected), :swap_unprotected)
    |> add_unless(flag(record, :thread_addresses_isolated), :thread_addresses_shared)
  end

  defp virtual_reasons(reasons, _record), do: reasons

  defp operating_reasons(reasons, %{kind: :operating_state} = record) do
    privileged = Map.get(record, :mode, :user) == :privileged

    reasons
    |> add_unless(flag(record, :boot_verified), :boot_unverified)
    |> add_unless(flag(record, :kernel_protected_memory), :kernel_memory_unprotected)
    |> add_if(
      not privileged and not flag(record, :system_call_interface),
      :user_without_system_calls
    )
    |> add_unless(flag(record, :scheduler_governed), :scheduler_ungoverned)
    |> add_unless(flag(record, :interrupt_handler), :interrupt_handler_absent)
    |> add_unless(flag(record, :process_states_tracked), :process_states_untracked)
    |> add_unless(flag(record, :memory_managed), :memory_unmanaged)
    |> add_unless(flag(record, :file_managed), :files_unmanaged)
    |> add_unless(flag(record, :io_managed), :io_unmanaged)
    |> add_unless(flag(record, :error_detection), :errors_undetected)
    |> add_unless(flag(record, :accounting_enabled), :accounting_disabled)
  end

  defp operating_reasons(reasons, _record), do: reasons

  @deny_reasons [
    :access_control_absent,
    :reference_monitor_absent,
    :access_unmediated,
    :policy_unenforced,
    :monitor_not_always_on,
    :monitor_bypassable,
    :monitor_disableable,
    :separation_absent,
    :objects_unprotected,
    :cross_domain_unmediated,
    :assurance_below_required,
    :process_not_isolated,
    :stack_executable,
    :addressing_unbounded,
    :check_use_race,
    :sensitive_pages_swappable,
    :boot_unverified,
    :kernel_memory_unprotected,
    :user_without_system_calls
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
