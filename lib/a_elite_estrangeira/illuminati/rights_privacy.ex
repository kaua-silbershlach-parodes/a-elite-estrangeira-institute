defmodule AEliteEstrangeira.Illuminati.RightsPrivacy do
  @moduledoc """
  Deterministic rights and privacy decision for protected assets
  and personal data records.

  Protection follows the form of the asset. A patent, trademark
  or servicemark is a formal grant: without a current filing the
  right is unproven and the asset is held. Copyright protects
  the expression, so distribution stays controlled and the
  licence terms stay recorded. A trade secret has no filing at
  all; it survives only while secrecy measures and need-to-know
  access hold, and it is denied the moment either lapses.
  Software is licensed, never sold outright, so recorded terms
  and controlled distribution gate every release.

  Personal data is collected lawfully, limited to a stated
  purpose, kept accurate, safeguarded and owned by an
  accountable controller. Disclosure needs consent or another
  lawful basis, the subject can examine and correct the record,
  and retention is bounded. Cross-border records add a known
  jurisdiction and a cooperation route, because the same act
  can be lawful in one country and unlawful in another and
  enforcement across borders is slow and costly. Breach
  monitoring close to the data and a notification plan are
  required before the record is trusted, since detection, not
  prevention alone, limits the damage. Identifiers are hashed
  only and counts stay integers.
  """

  @kinds [
    :patent,
    :copyright,
    :trademark,
    :servicemark,
    :trade_secret,
    :software_license,
    :personal_data
  ]
  @formal_kinds [:patent, :trademark, :servicemark]
  @boolean_fields [
    :registered,
    :filing_current,
    :secrecy_measures,
    :need_to_know,
    :consent,
    :lawful_basis,
    :purpose_limited,
    :collection_limited,
    :accurate,
    :safeguards,
    :accountable_owner,
    :subject_access,
    :correction_path,
    :cross_border,
    :jurisdiction_known,
    :cooperation_route,
    :breach_monitoring,
    :notification_plan,
    :license_terms_recorded,
    :distribution_controlled
  ]
  @max_records 64
  @max_retention_days 36_500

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
           cross_border: Enum.count(evaluated, & &1.cross_border),
           personal_data: Enum.count(evaluated, &(&1.kind == :personal_data))
         }
       }}
    else
      _ -> {:error, :invalid_request}
    end
  end

  def evaluate(_request), do: {:error, :invalid_request}

  defp valid_record?(%{} = record) do
    kind = Map.get(record, :kind)
    retention = Map.get(record, :retention_days, 0)
    count = Map.get(record, :records_count, 0)

    kind in @kinds and
      Enum.all?(@boolean_fields, fn field ->
        value = Map.get(record, field, false)
        is_boolean(value)
      end) and
      is_integer(retention) and retention >= 0 and retention <= @max_retention_days and
      is_integer(count) and count >= 0
  end

  defp valid_record?(_record), do: false

  defp evaluate_record(record) do
    reasons =
      []
      |> formal_reasons(record)
      |> secrecy_reasons(record)
      |> licence_reasons(record)
      |> privacy_reasons(record)
      |> border_reasons(record)
      |> breach_reasons(record)

    decision = decide(reasons)

    %{
      kind: record.kind,
      cross_border: Map.get(record, :cross_border, false),
      decision: decision,
      reasons: reasons,
      score: score(reasons)
    }
  end

  defp formal_reasons(reasons, %{kind: kind} = record) when kind in @formal_kinds do
    reasons
    |> add_unless(Map.get(record, :registered, false), :right_unregistered)
    |> add_unless(Map.get(record, :filing_current, false), :filing_not_current)
  end

  defp formal_reasons(reasons, _record), do: reasons

  defp secrecy_reasons(reasons, %{kind: :trade_secret} = record) do
    reasons
    |> add_unless(Map.get(record, :secrecy_measures, false), :secrecy_measures_missing)
    |> add_unless(Map.get(record, :need_to_know, false), :need_to_know_missing)
  end

  defp secrecy_reasons(reasons, _record), do: reasons

  defp licence_reasons(reasons, %{kind: kind} = record)
       when kind in [:copyright, :software_license] do
    reasons
    |> add_unless(Map.get(record, :license_terms_recorded, false), :licence_terms_unrecorded)
    |> add_unless(
      Map.get(record, :distribution_controlled, false),
      :distribution_uncontrolled
    )
  end

  defp licence_reasons(reasons, _record), do: reasons

  defp privacy_reasons(reasons, %{kind: :personal_data} = record) do
    lawful =
      Map.get(record, :consent, false) or Map.get(record, :lawful_basis, false)

    reasons
    |> add_unless(lawful, :no_lawful_basis)
    |> add_unless(Map.get(record, :purpose_limited, false), :purpose_unlimited)
    |> add_unless(Map.get(record, :collection_limited, false), :collection_unlimited)
    |> add_unless(Map.get(record, :accurate, false), :accuracy_unensured)
    |> add_unless(Map.get(record, :safeguards, false), :safeguards_missing)
    |> add_unless(Map.get(record, :accountable_owner, false), :no_accountable_owner)
    |> add_unless(Map.get(record, :subject_access, false), :subject_access_missing)
    |> add_unless(Map.get(record, :correction_path, false), :correction_path_missing)
    |> add_if(Map.get(record, :retention_days, 0) == 0, :retention_unbounded)
  end

  defp privacy_reasons(reasons, _record), do: reasons

  defp border_reasons(reasons, record) do
    if Map.get(record, :cross_border, false) do
      reasons
      |> add_unless(Map.get(record, :jurisdiction_known, false), :jurisdiction_unknown)
      |> add_unless(Map.get(record, :cooperation_route, false), :no_cooperation_route)
    else
      reasons
    end
  end

  defp breach_reasons(reasons, %{kind: :personal_data} = record) do
    reasons
    |> add_unless(Map.get(record, :breach_monitoring, false), :breach_monitoring_missing)
    |> add_unless(Map.get(record, :notification_plan, false), :notification_plan_missing)
  end

  defp breach_reasons(reasons, _record), do: reasons

  @deny_reasons [
    :secrecy_measures_missing,
    :need_to_know_missing,
    :no_lawful_basis,
    :safeguards_missing,
    :no_accountable_owner
  ]

  defp decide(reasons) do
    cond do
      Enum.any?(reasons, &(&1 in @deny_reasons)) -> :deny
      reasons == [] -> :allow
      true -> :hold
    end
  end

  defp score(reasons), do: max(0, 100 - 15 * length(reasons))

  defp count_decision(records, decision),
    do: Enum.count(records, &(&1.decision == decision))

  defp add_unless(reasons, true, _reason), do: reasons
  defp add_unless(reasons, false, reason), do: reasons ++ [reason]

  defp add_if(reasons, true, reason), do: reasons ++ [reason]
  defp add_if(reasons, false, _reason), do: reasons
end
