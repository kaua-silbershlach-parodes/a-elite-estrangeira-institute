defmodule AEliteEstrangeira.Illuminati.AuthorizationModels do
  @moduledoc """
  Deterministic authorization models and reference monitor.

  Every interaction is a subject acting on an object under rules
  and labels. The reference monitor mediates each request, is
  tamper proof, always invoked and verifiable, and denies by
  default. Labels are in addition to permissions: clearance must
  dominate classification and need-to-know categories must be
  held before any permission is considered.

  The access matrix is read two ways: a column is the access
  control list of one object, a row is the capability table of
  one subject. Capabilities only attenuate: a program launched
  by a subject receives at most the subject rights, never more.

  Mandatory control is enforced by the system and cannot be
  overridden by owner or administrator. Discretionary control
  lets the owner grant, so sensitive grants need central
  approval, justification and expiry. Non-discretionary control
  puts a central authority in charge through rules, roles,
  tasks and attributes. Role maturity runs from direct lists to
  access dictated by job function. Attribute decisions combine
  subject and object attributes with origin, time, place,
  device and factor strength.

  Content and context also decide: inspected content, failed
  attempts, quotas and connection counts can deny, throttle or
  demand a human challenge. Interfaces expose only functions
  the role may use, and temporal windows isolate work that
  must not interfere.

  Only metadata enters this module: kinds, labels, counts,
  flags and hashes. No raw identifier, credential or content
  is accepted, stored or returned.
  """

  @models [:mandatory, :discretionary, :rule_based, :role_based, :task_based, :attribute_based]
  @subject_kinds [:user, :process, :device, :service_account, :computer_account]
  @object_kinds [:file, :directory, :pipe, :device, :socket, :port, :record, :application]
  @actions [:read, :write, :execute]
  @label_levels %{public: 0, internal: 1, confidential: 2, secret: 3, top_secret: 4}
  @rbac_levels %{
    non_rbac: 0,
    limited_rbac: 1,
    hybrid_rbac: 2,
    full_rbac: 3
  }
  @origins [:cli, :api, :vpn, :web, :local]
  @max_matrix_entries 10_000
  @challenge_failed_threshold 5
  @lockout_failed_threshold 10

  def models, do: @models
  def subject_kinds, do: @subject_kinds
  def object_kinds, do: @object_kinds
  def actions, do: @actions
  def label_levels, do: @label_levels
  def rbac_levels, do: @rbac_levels
  def origins, do: @origins

  def reference_monitor(%{} = request) do
    with {:ok, subject} <- kind(request, :subject_kind, @subject_kinds),
         {:ok, object} <- kind(request, :object_kind, @object_kinds),
         {:ok, action} <- kind(request, :action, @actions),
         {:ok, clearance} <- label(request, :clearance),
         {:ok, classification} <- label(request, :classification),
         {:ok, held} <- categories(request, :subject_categories),
         {:ok, required} <- categories(request, :object_categories),
         {:ok, granted} <- action_list(request, :granted_actions) do
      reasons =
        []
        |> add_if(not flag(request, :always_invoked, true), :monitor_not_always_invoked)
        |> add_if(not flag(request, :tamper_proof, true), :monitor_not_tamper_proof)
        |> add_if(not flag(request, :verifiable, true), :monitor_not_verifiable)
        |> add_if(clearance < classification, :clearance_below_classification)
        |> add_if(not MapSet.subset?(required, held), :need_to_know_not_met)
        |> add_if(action not in granted, :action_not_granted)

      {:ok,
       %{
         decision: if(reasons == [], do: :allow, else: :deny),
         reasons: Enum.reverse(reasons),
         subject_kind: subject,
         object_kind: object,
         action: action,
         deny_by_default: true,
         labels_in_addition_to_permissions: true
       }}
    end
  end

  def reference_monitor(_request), do: {:error, :invalid_request}

  def matrix_decision(%{} = request) do
    with {:ok, entries} <- matrix_entries(request),
         {:ok, subject} <- hash(request, :subject_hash),
         {:ok, object} <- hash(request, :object_hash),
         {:ok, action} <- kind(request, :action, @actions) do
      entry =
        Enum.find(entries, fn entry ->
          entry.subject_hash == subject and entry.object_hash == object
        end)

      granted = if entry, do: entry.actions, else: []

      {:ok,
       %{
         decision: if(action in granted, do: :allow, else: :deny),
         granted_actions: granted,
         acl: acl(entries, object),
         capability_table: capability_table(entries, subject),
         entry_count: length(entries)
       }}
    end
  end

  def matrix_decision(_request), do: {:error, :invalid_request}

  def capability_attenuation(%{} = request) do
    with {:ok, parent} <- action_list(request, :subject_actions),
         {:ok, child} <- action_list(request, :program_actions) do
      excess = child -- parent

      {:ok,
       %{
         decision: if(excess == [], do: :allow, else: :deny),
         effective_actions: child -- excess,
         excess_actions: excess,
         attenuation_only: true
       }}
    end
  end

  def capability_attenuation(_request), do: {:error, :invalid_request}

  def mandatory_access(%{} = request) do
    with {:ok, clearance} <- label(request, :clearance),
         {:ok, classification} <- label(request, :classification),
         {:ok, held} <- categories(request, :subject_categories),
         {:ok, required} <- categories(request, :object_categories) do
      reasons =
        []
        |> add_if(clearance < classification, :clearance_below_classification)
        |> add_if(not MapSet.subset?(required, held), :need_to_know_not_met)
        |> add_if(not flag(request, :subject_vetted, false), :subject_not_vetted)
        |> add_if(not flag(request, :object_labeled, false), :object_not_labeled)

      {:ok,
       %{
         decision: if(reasons == [], do: :allow, else: :deny),
         reasons: Enum.reverse(reasons),
         system_enforced: true,
         owner_override: false,
         administrator_override: false,
         protects: :confidentiality,
         assumptions: [
           :trusted_administrators,
           :correct_labels,
           :no_shared_accounts,
           :physical_security
         ]
       }}
    end
  end

  def mandatory_access(_request), do: {:error, :invalid_request}

  def discretionary_grant(%{} = request) do
    with {:ok, classification} <- label(request, :classification),
         {:ok, actions} <- action_list(request, :granted_actions) do
      sensitive = classification >= @label_levels.confidential

      reasons =
        []
        |> add_if(not flag(request, :grantor_is_owner, false), :grantor_not_owner)
        |> add_if(actions == [], :no_actions_granted)
        |> add_if(
          sensitive and not flag(request, :central_approval, false),
          :central_approval_required
        )
        |> add_if(
          sensitive and not flag(request, :justification_recorded, false),
          :justification_required
        )
        |> add_if(not positive_integer?(Map.get(request, :expires_in_days)), :expiry_required)
        |> add_if(flag(request, :grantee_compromised, false), :grantee_compromised)

      {:ok,
       %{
         decision: if(reasons == [], do: :allow, else: :deny),
         reasons: Enum.reverse(reasons),
         sensitive: sensitive,
         owner_discretion: true,
         audit_required: true
       }}
    end
  end

  def discretionary_grant(_request), do: {:error, :invalid_request}

  def rbac_maturity(level) when is_map_key(@rbac_levels, level) do
    score = Map.fetch!(@rbac_levels, level)

    {:ok,
     %{
       level: level,
       score: score,
       max_score: 3,
       direct_acl: level == :non_rbac,
       job_function_dictated: level == :full_rbac,
       finding: if(score < 3, do: :raise_maturity, else: :mature)
     }}
  end

  def rbac_maturity(_level), do: {:error, :invalid_request}

  def role_decision(%{} = request) do
    with {:ok, roles} <- atom_list(request, :subject_roles),
         {:ok, action} <- kind(request, :action, @actions),
         {:ok, object} <- hash(request, :object_hash),
         {:ok, permissions} <- role_permissions(request) do
      granted =
        permissions
        |> Enum.filter(fn permission ->
          permission.role in roles and permission.object_hash == object
        end)
        |> Enum.flat_map(& &1.actions)
        |> Enum.uniq()

      conflicts = role_conflicts(request, roles)

      reasons =
        []
        |> add_if(action not in granted, :role_lacks_action)
        |> add_if(conflicts != [], :separation_of_duties_conflict)

      {:ok,
       %{
         decision: if(reasons == [], do: :allow, else: :deny),
         reasons: Enum.reverse(reasons),
         granted_actions: granted,
         conflicting_roles: conflicts,
         central_authority: true
       }}
    end
  end

  def role_decision(_request), do: {:error, :invalid_request}

  def attribute_decision(%{} = request) do
    with {:ok, clearance} <- label(request, :clearance),
         {:ok, classification} <- label(request, :classification),
         {:ok, origin} <- kind(request, :origin, @origins),
         {:ok, hour} <- hour(request) do
      sensitive = classification >= @label_levels.confidential

      reasons =
        []
        |> add_if(clearance < classification, :clearance_below_classification)
        |> add_if(sensitive and not flag(request, :mfa_verified, false), :mfa_required)
        |> add_if(sensitive and flag(request, :personal_device, false), :managed_device_required)
        |> add_if(origin not in allowed_origins(request), :origin_not_allowed)
        |> add_if(not in_window?(hour, request), :outside_time_window)
        |> add_if(not flag(request, :geolocation_allowed, true), :geolocation_not_allowed)
        |> add_if(not flag(request, :attributes_fresh, true), :stale_attributes)

      step_up =
        reasons != [] and
          Enum.all?(reasons, &(&1 in [:mfa_required, :managed_device_required]))

      {:ok,
       %{
         decision:
           cond do
             reasons == [] -> :allow
             step_up -> :step_up
             true -> :deny
           end,
         reasons: Enum.reverse(reasons),
         origin: origin,
         sensitive: sensitive
       }}
    end
  end

  def attribute_decision(_request), do: {:error, :invalid_request}

  def content_context_decision(%{} = request) do
    with {:ok, content} <- label(request, :content_classification),
         {:ok, clearance} <- label(request, :clearance),
         {:ok, failed} <- count(request, :failed_attempts),
         {:ok, quota_used} <- count(request, :quota_used),
         {:ok, quota_limit} <- count(request, :quota_limit),
         {:ok, connections} <- count(request, :connections_today),
         {:ok, connection_limit} <- count(request, :connection_limit) do
      reasons =
        []
        |> add_if(content > clearance, :content_above_clearance)
        |> add_if(flag(request, :prohibited_content, false), :prohibited_content)
        |> add_if(failed >= @lockout_failed_threshold, :account_locked)
        |> add_if(quota_limit > 0 and quota_used >= quota_limit, :quota_exceeded)
        |> add_if(
          connection_limit > 0 and connections >= connection_limit,
          :connection_limit_reached
        )

      challenge = failed >= @challenge_failed_threshold and failed < @lockout_failed_threshold

      {:ok,
       %{
         decision:
           cond do
             reasons != [] -> :deny
             challenge -> :challenge
             true -> :allow
           end,
         reasons: Enum.reverse(reasons),
         human_challenge_required: challenge,
         quota_remaining: max(quota_limit - quota_used, 0)
       }}
    end
  end

  def content_context_decision(_request), do: {:error, :invalid_request}

  def human_challenge_gate(%{} = request) do
    with {:ok, failed} <- count(request, :failed_attempts),
         {:ok, signups} <- count(request, :signups_last_hour) do
      risk =
        failed >= @challenge_failed_threshold or signups >= 20 or
          flag(request, :automation_suspected, false)

      locked = failed >= @lockout_failed_threshold

      {:ok,
       %{
         decision:
           cond do
             locked -> :deny
             risk and not flag(request, :challenge_passed, false) -> :challenge
             true -> :allow
           end,
         challenge_required: risk and not locked,
         locked: locked,
         always_on: false
       }}
    end
  end

  def human_challenge_gate(_request), do: {:error, :invalid_request}

  def constrained_interface(%{} = request) do
    with {:ok, privileges} <- atom_list(request, :privileges),
         {:ok, items} <- interface_items(request) do
      visible =
        Enum.filter(items, fn item -> item.required_privilege in privileges end)

      {:ok,
       %{
         visible_functions: Enum.map(visible, & &1.function),
         hidden_count: length(items) - length(visible),
         server_enforcement_required: true
       }}
    end
  end

  def constrained_interface(_request), do: {:error, :invalid_request}

  def temporal_isolation(%{} = request) do
    with {:ok, hour} <- hour(request),
         {:ok, start_hour} <- hour_value(Map.get(request, :window_start_hour)),
         {:ok, end_hour} <- hour_value(Map.get(request, :window_end_hour)) do
      in_window = window_contains?(hour, start_hour, end_hour)
      maintenance = flag(request, :maintenance_running, false)

      reasons =
        []
        |> add_if(not in_window, :outside_time_window)
        |> add_if(maintenance, :maintenance_in_progress)

      {:ok,
       %{
         decision: if(reasons == [], do: :allow, else: :deny),
         reasons: Enum.reverse(reasons),
         isolated: reasons == []
       }}
    end
  end

  def temporal_isolation(_request), do: {:error, :invalid_request}

  def evaluate(%{} = request) do
    with {:ok, model} <- kind(request, :model, @models) do
      result =
        case model do
          :mandatory -> mandatory_access(request)
          :discretionary -> discretionary_grant(request)
          :role_based -> role_decision(request)
          :attribute_based -> attribute_decision(request)
          :rule_based -> reference_monitor(request)
          :task_based -> role_decision(request)
        end

      case result do
        {:ok, decision} -> {:ok, Map.put(decision, :model, model)}
        error -> error
      end
    end
  end

  def evaluate(_request), do: {:error, :invalid_request}

  defp acl(entries, object) do
    entries
    |> Enum.filter(&(&1.object_hash == object))
    |> Enum.map(&%{subject_hash: &1.subject_hash, actions: &1.actions})
  end

  defp capability_table(entries, subject) do
    entries
    |> Enum.filter(&(&1.subject_hash == subject))
    |> Enum.map(&%{object_hash: &1.object_hash, actions: &1.actions})
  end

  defp matrix_entries(request) do
    case Map.get(request, :entries) do
      entries when is_list(entries) and length(entries) <= @max_matrix_entries ->
        if Enum.all?(entries, &valid_entry?/1) do
          {:ok,
           Enum.map(entries, fn entry ->
             %{
               subject_hash: entry.subject_hash,
               object_hash: entry.object_hash,
               actions: Enum.uniq(entry.actions)
             }
           end)}
        else
          {:error, :invalid_request}
        end

      _other ->
        {:error, :invalid_request}
    end
  end

  defp valid_entry?(%{subject_hash: subject, object_hash: object, actions: actions})
       when is_binary(subject) and subject != "" and is_binary(object) and object != "" and
              is_list(actions) do
    Enum.all?(actions, &(&1 in @actions))
  end

  defp valid_entry?(_entry), do: false

  defp role_permissions(request) do
    case Map.get(request, :role_permissions) do
      permissions when is_list(permissions) ->
        if Enum.all?(permissions, &valid_permission?/1) do
          {:ok, permissions}
        else
          {:error, :invalid_request}
        end

      _other ->
        {:error, :invalid_request}
    end
  end

  defp valid_permission?(%{role: role, object_hash: object, actions: actions})
       when is_atom(role) and is_binary(object) and object != "" and is_list(actions) do
    Enum.all?(actions, &(&1 in @actions))
  end

  defp valid_permission?(_permission), do: false

  defp role_conflicts(request, roles) do
    case Map.get(request, :conflicting_role_pairs, []) do
      pairs when is_list(pairs) ->
        pairs
        |> Enum.filter(fn
          {left, right} -> left in roles and right in roles
          _other -> false
        end)
        |> Enum.flat_map(fn {left, right} -> [left, right] end)
        |> Enum.uniq()

      _other ->
        []
    end
  end

  defp interface_items(request) do
    case Map.get(request, :items) do
      items when is_list(items) ->
        if Enum.all?(items, &valid_item?/1) do
          {:ok, items}
        else
          {:error, :invalid_request}
        end

      _other ->
        {:error, :invalid_request}
    end
  end

  defp valid_item?(%{function: function, required_privilege: privilege})
       when is_atom(function) and is_atom(privilege),
       do: true

  defp valid_item?(_item), do: false

  defp allowed_origins(request) do
    case Map.get(request, :allowed_origins, @origins) do
      origins when is_list(origins) -> Enum.filter(origins, &(&1 in @origins))
      _other -> []
    end
  end

  defp in_window?(hour, request) do
    with {:ok, start_hour} <- hour_value(Map.get(request, :window_start_hour, 0)),
         {:ok, end_hour} <- hour_value(Map.get(request, :window_end_hour, 23)) do
      window_contains?(hour, start_hour, end_hour)
    else
      _error -> false
    end
  end

  defp window_contains?(hour, start_hour, end_hour) when start_hour <= end_hour do
    hour >= start_hour and hour <= end_hour
  end

  defp window_contains?(hour, start_hour, end_hour) do
    hour >= start_hour or hour <= end_hour
  end

  defp kind(request, key, allowed) do
    value = Map.get(request, key)
    if value in allowed, do: {:ok, value}, else: {:error, :invalid_request}
  end

  defp label(request, key) do
    case Map.get(request, key) do
      value when is_map_key(@label_levels, value) -> {:ok, Map.fetch!(@label_levels, value)}
      _other -> {:error, :invalid_request}
    end
  end

  defp categories(request, key) do
    case Map.get(request, key, []) do
      values when is_list(values) ->
        if Enum.all?(values, &is_atom/1) do
          {:ok, MapSet.new(values)}
        else
          {:error, :invalid_request}
        end

      _other ->
        {:error, :invalid_request}
    end
  end

  defp action_list(request, key) do
    case Map.get(request, key) do
      values when is_list(values) ->
        if Enum.all?(values, &(&1 in @actions)) do
          {:ok, Enum.uniq(values)}
        else
          {:error, :invalid_request}
        end

      _other ->
        {:error, :invalid_request}
    end
  end

  defp atom_list(request, key) do
    case Map.get(request, key) do
      values when is_list(values) ->
        if Enum.all?(values, &is_atom/1) do
          {:ok, Enum.uniq(values)}
        else
          {:error, :invalid_request}
        end

      _other ->
        {:error, :invalid_request}
    end
  end

  defp hash(request, key) do
    case Map.get(request, key) do
      value when is_binary(value) and value != "" -> {:ok, value}
      _other -> {:error, :invalid_request}
    end
  end

  defp count(request, key) do
    case Map.get(request, key, 0) do
      value when is_integer(value) and value >= 0 -> {:ok, value}
      _other -> {:error, :invalid_request}
    end
  end

  defp hour(request), do: hour_value(Map.get(request, :hour))

  defp hour_value(value) when is_integer(value) and value >= 0 and value <= 23,
    do: {:ok, value}

  defp hour_value(_value), do: {:error, :invalid_request}

  defp flag(request, key, default) do
    case Map.get(request, key, default) do
      value when is_boolean(value) -> value
      _other -> default
    end
  end

  defp positive_integer?(value), do: is_integer(value) and value > 0

  defp add_if(reasons, true, reason), do: [reason | reasons]
  defp add_if(reasons, false, _reason), do: reasons
end
