defmodule AEliteEstrangeira.Illuminati.AssetClassification do
  @moduledoc """
  Deterministic awareness, training and information
  classification decision.

  Policy tells people what to do, training provides the
  skill set and awareness changes behavior. Social
  engineering manipulates people, so awareness reaches
  everyone, stays role relevant and runs as an ongoing
  process instead of a one-time or annual checkup.
  Effective awareness lowers phishing susceptibility,
  raises incident notification and turns users into a
  line of defense, with management support sustained
  even when no incident has occurred. Training is the
  intensive layer for people directly involved with
  security, such as developers, system administrators
  and project managers, while awareness still applies
  to all. Situational awareness has a formal owner and
  refreshes whenever threats or vulnerabilities change,
  because a quarterly or annual cycle is too slow.

  Security manages risk to critical information through
  its life cycle: classification, categorization,
  ownership and maintenance, with the location of
  critical information known. Value sits in the data a
  system houses, processes or transmits, not in the
  hardware, so classification starts from data-oriented
  risk and from where regulated data is housed and
  accessible. Labels scale protection to sensitivity:
  public, official use only, internal use only, company
  proprietary, sensitive but unclassified, confidential,
  secret and top secret, and subject label matching
  object label never replaces need to know. High data
  and the systems that contain or can reach it are
  identified first. Criteria are value, age, useful
  life and personal association, so outdated data stops
  consuming protection. Regulated classes cover
  personal, health and cardholder data. Distribution
  outside the organization needs senior approval and a
  non-disclosure agreement, unless a court order, legal
  statute, public records request or contract compels
  release. Ownership roles are business or mission
  owner, data owner, system owner, custodians and
  users; the business owner funds, staffs, enforces,
  audits and receives violation reports for the program.
  Identifiers are hashed only and counts stay integers.
  """

  @kinds [
    :awareness,
    :training,
    :situational_awareness,
    :information_asset,
    :distribution,
    :ownership
  ]
  @labels [
    :public,
    :official_use_only,
    :internal_use_only,
    :company_proprietary,
    :sensitive_unclassified,
    :confidential,
    :secret,
    :top_secret
  ]
  @regulated [:none, :personal, :health, :cardholder]
  @roles [:all_staff, :developer, :system_administrator, :project_manager, :security_staff]
  @boolean_fields [
    :policy_defined,
    :role_relevant,
    :ongoing,
    :social_engineering_covered,
    :client_side_covered,
    :reporting_route,
    :metrics_tracked,
    :management_support,
    :intensive,
    :awareness_also_required,
    :formal_owner,
    :refresh_on_change,
    :location_known,
    :categorized,
    :owner_assigned,
    :maintenance_defined,
    :need_to_know,
    :high_data_identified,
    :containing_systems_known,
    :access_paths_known,
    :value_assessed,
    :age_assessed,
    :useful_life_assessed,
    :personal_association_assessed,
    :senior_approval,
    :nda_on_file,
    :legally_compelled,
    :contract_obligation,
    :business_owner,
    :data_owner,
    :system_owner,
    :custodians,
    :users_defined,
    :funding_provided,
    :staffing_provided,
    :enforcement_defined,
    :audit_program,
    :violation_reports
  ]
  @max_records 64
  @max_cadence_days 365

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
           high_label:
             Enum.count(evaluated, &(&1.label in [:confidential, :secret, :top_secret])),
           regulated: Enum.count(evaluated, &(&1.regulated != :none))
         }
       }}
    else
      _ -> {:error, :invalid_request}
    end
  end

  def evaluate(_request), do: {:error, :invalid_request}

  defp valid_record?(%{} = record) do
    cadence = Map.get(record, :cadence_days, 0)
    count = Map.get(record, :records_count, 0)

    Map.get(record, :kind) in @kinds and
      Map.get(record, :label, :internal_use_only) in @labels and
      Map.get(record, :regulated, :none) in @regulated and
      Map.get(record, :role, :all_staff) in @roles and
      Enum.all?(@boolean_fields, fn field -> is_boolean(Map.get(record, field, false)) end) and
      is_integer(cadence) and cadence >= 0 and cadence <= @max_cadence_days and
      is_integer(count) and count >= 0
  end

  defp valid_record?(_record), do: false

  defp evaluate_record(record) do
    reasons =
      []
      |> awareness_reasons(record)
      |> training_reasons(record)
      |> situational_reasons(record)
      |> asset_reasons(record)
      |> distribution_reasons(record)
      |> ownership_reasons(record)

    %{
      kind: record.kind,
      label: Map.get(record, :label, :internal_use_only),
      regulated: Map.get(record, :regulated, :none),
      decision: decide(reasons),
      reasons: reasons,
      score: max(0, 100 - 10 * length(reasons))
    }
  end

  defp awareness_reasons(reasons, %{kind: :awareness} = record) do
    reasons
    |> add_unless(Map.get(record, :policy_defined, false), :policy_missing)
    |> add_unless(Map.get(record, :role_relevant, false), :not_role_relevant)
    |> add_unless(Map.get(record, :ongoing, false), :not_ongoing)
    |> add_if(
      Map.get(record, :cadence_days, 0) == 0 or Map.get(record, :cadence_days, 0) >= 365,
      :cadence_too_slow
    )
    |> add_unless(
      Map.get(record, :social_engineering_covered, false),
      :social_engineering_uncovered
    )
    |> add_unless(Map.get(record, :client_side_covered, false), :client_side_uncovered)
    |> add_unless(Map.get(record, :reporting_route, false), :reporting_route_missing)
    |> add_unless(Map.get(record, :metrics_tracked, false), :metrics_untracked)
    |> add_unless(Map.get(record, :management_support, false), :management_support_missing)
  end

  defp awareness_reasons(reasons, _record), do: reasons

  defp training_reasons(reasons, %{kind: :training} = record) do
    reasons
    |> add_unless(Map.get(record, :intensive, false), :training_not_intensive)
    |> add_if(Map.get(record, :role, :all_staff) == :all_staff, :training_role_unscoped)
    |> add_unless(Map.get(record, :awareness_also_required, false), :awareness_not_required)
    |> add_unless(Map.get(record, :policy_defined, false), :policy_missing)
  end

  defp training_reasons(reasons, _record), do: reasons

  defp situational_reasons(reasons, %{kind: :situational_awareness} = record) do
    reasons
    |> add_unless(Map.get(record, :formal_owner, false), :situational_owner_missing)
    |> add_unless(Map.get(record, :refresh_on_change, false), :refresh_trigger_missing)
    |> add_if(
      Map.get(record, :cadence_days, 0) == 0 or Map.get(record, :cadence_days, 0) > 31,
      :situational_cadence_too_slow
    )
  end

  defp situational_reasons(reasons, _record), do: reasons

  defp asset_reasons(reasons, %{kind: :information_asset} = record) do
    high =
      Map.get(record, :label, :internal_use_only) in [:confidential, :secret, :top_secret] or
        Map.get(record, :regulated, :none) != :none

    reasons
    |> add_unless(Map.get(record, :location_known, false), :location_unknown)
    |> add_unless(Map.get(record, :categorized, false), :uncategorized)
    |> add_unless(Map.get(record, :owner_assigned, false), :owner_unassigned)
    |> add_unless(Map.get(record, :maintenance_defined, false), :maintenance_undefined)
    |> add_unless(Map.get(record, :value_assessed, false), :value_unassessed)
    |> add_unless(Map.get(record, :age_assessed, false), :age_unassessed)
    |> add_unless(Map.get(record, :useful_life_assessed, false), :useful_life_unassessed)
    |> add_unless(
      Map.get(record, :personal_association_assessed, false),
      :personal_association_unassessed
    )
    |> add_if(high and not Map.get(record, :need_to_know, false), :need_to_know_missing)
    |> add_if(high and not Map.get(record, :high_data_identified, false), :high_data_unidentified)
    |> add_if(
      high and not Map.get(record, :containing_systems_known, false),
      :containing_systems_unknown
    )
    |> add_if(high and not Map.get(record, :access_paths_known, false), :access_paths_unknown)
  end

  defp asset_reasons(reasons, _record), do: reasons

  defp distribution_reasons(reasons, %{kind: :distribution} = record) do
    compelled =
      Map.get(record, :legally_compelled, false) or Map.get(record, :contract_obligation, false)

    classified = Map.get(record, :label, :internal_use_only) != :public

    if classified and not compelled do
      reasons
      |> add_unless(Map.get(record, :senior_approval, false), :senior_approval_missing)
      |> add_unless(Map.get(record, :nda_on_file, false), :nda_missing)
      |> add_unless(Map.get(record, :need_to_know, false), :need_to_know_missing)
    else
      reasons
    end
  end

  defp distribution_reasons(reasons, _record), do: reasons

  defp ownership_reasons(reasons, %{kind: :ownership} = record) do
    reasons
    |> add_unless(Map.get(record, :business_owner, false), :business_owner_missing)
    |> add_unless(Map.get(record, :data_owner, false), :data_owner_missing)
    |> add_unless(Map.get(record, :system_owner, false), :system_owner_missing)
    |> add_unless(Map.get(record, :custodians, false), :custodians_missing)
    |> add_unless(Map.get(record, :users_defined, false), :users_undefined)
    |> add_unless(Map.get(record, :funding_provided, false), :funding_missing)
    |> add_unless(Map.get(record, :staffing_provided, false), :staffing_missing)
    |> add_unless(Map.get(record, :enforcement_defined, false), :enforcement_undefined)
    |> add_unless(Map.get(record, :audit_program, false), :audit_program_missing)
    |> add_unless(Map.get(record, :violation_reports, false), :violation_reports_missing)
  end

  defp ownership_reasons(reasons, _record), do: reasons

  @deny_reasons [
    :need_to_know_missing,
    :owner_unassigned,
    :senior_approval_missing,
    :nda_missing,
    :business_owner_missing,
    :data_owner_missing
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
