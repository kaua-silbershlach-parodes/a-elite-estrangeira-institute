defmodule AEliteEstrangeira.Illuminati.CompliancePolicy do
  @moduledoc """
  Deterministic compliance, ethics and policy decision.

  Payment data brings its whole environment into scope unless
  that environment is segmented away from general systems.
  Inside scope, twelve controls stand together: a maintained
  firewall, no vendor defaults, protected stored data,
  encrypted transmission over open networks, malware
  protection, secure development, need-to-know access,
  identified and authenticated access, restricted physical
  access, tracked access, regular security testing and a
  personnel security policy. An assessment alone never
  proves security; testing and monitoring must stay current
  after compliance is claimed.

  Ethics decides before action. Society and public trust
  come first, then honest and legal conduct, diligent and
  competent service to principals, and care for the
  profession. Unauthorized access, retaliation, piracy,
  privacy or integrity violation, safety harm and unfair
  dealing are denied outright. A conflict of interest must
  be disclosed and separated, service stays inside proven
  competence, and a gray area goes to an ethics review
  route with the case sanitized and the governing canon
  cited before anyone acts.

  Policy is a directive control: it states expected
  behavior, it does not enforce itself. A complete policy
  carries purpose, related documents, cancellation,
  background, scope, statement, responsibility and
  ownership, is known and understood by the people it
  binds, fits its own context instead of being copied,
  and never conflicts with law. Enterprise, division,
  local and issue-specific levels may detail or tighten a
  higher requirement; no lower level may waive one.
  """

  @kinds [:payment_scope, :ethics_decision, :policy]
  @levels [:enterprise, :division, :local, :issue_specific]
  @boolean_fields [
    :stores_payment_data,
    :transmits_payment_data,
    :processes_payment_data,
    :segmented,
    :firewall_maintained,
    :vendor_defaults_removed,
    :stored_data_protected,
    :transmission_encrypted,
    :malware_protection,
    :secure_development,
    :need_to_know,
    :authenticated_access,
    :physical_access_restricted,
    :access_tracked,
    :security_tested,
    :personnel_policy,
    :assessed_compliant,
    :protects_society,
    :honest,
    :legal,
    :stakeholder_notice,
    :contracts_observed,
    :conflict_of_interest,
    :conflict_disclosed,
    :conflict_separated,
    :competent,
    :diligent,
    :preserves_trust,
    :advances_profession,
    :maintains_competence,
    :unauthorized_access,
    :retaliation,
    :piracy,
    :privacy_violation,
    :integrity_violation,
    :safety_harm,
    :unfair_dealing,
    :gray_area,
    :ethics_review_route,
    :case_sanitized,
    :canon_cited,
    :purpose,
    :related_documents,
    :cancellation,
    :background,
    :scope_defined,
    :statement,
    :responsibility,
    :ownership,
    :known_to_staff,
    :understood_by_staff,
    :acknowledged_current_version,
    :tailored_to_context,
    :conflicts_with_law,
    :directive_only,
    :preventive_control,
    :enforcement_expected,
    :waives_higher_requirement,
    :tightens_higher_requirement
  ]
  @payment_controls [
    firewall_maintained: :firewall_unmaintained,
    vendor_defaults_removed: :vendor_defaults_present,
    stored_data_protected: :stored_data_unprotected,
    transmission_encrypted: :transmission_unencrypted,
    malware_protection: :malware_protection_missing,
    secure_development: :development_unsecured,
    need_to_know: :need_to_know_missing,
    authenticated_access: :access_unauthenticated,
    physical_access_restricted: :physical_access_unrestricted,
    access_tracked: :access_untracked,
    security_tested: :security_untested,
    personnel_policy: :personnel_policy_missing
  ]
  @policy_components [
    purpose: :purpose_missing,
    related_documents: :related_documents_missing,
    cancellation: :cancellation_missing,
    background: :background_missing,
    scope_defined: :scope_undefined,
    statement: :statement_missing,
    responsibility: :responsibility_missing,
    ownership: :ownership_missing
  ]
  @harm_fields [
    unauthorized_access: :unauthorized_access,
    retaliation: :retaliation,
    piracy: :piracy,
    privacy_violation: :privacy_violation,
    integrity_violation: :integrity_violation,
    safety_harm: :safety_harm,
    unfair_dealing: :unfair_dealing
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
           payment_scope: Enum.count(evaluated, &(&1.kind == :payment_scope)),
           ethics_decisions: Enum.count(evaluated, &(&1.kind == :ethics_decision)),
           policies: Enum.count(evaluated, &(&1.kind == :policy))
         }
       }}
    else
      _ -> {:error, :invalid_request}
    end
  end

  def evaluate(_request), do: {:error, :invalid_request}

  defp valid_record?(%{} = record) do
    kind = Map.get(record, :kind)
    level = Map.get(record, :level, :enterprise)

    kind in @kinds and level in @levels and
      Enum.all?(@boolean_fields, fn field ->
        is_boolean(Map.get(record, field, false))
      end)
  end

  defp valid_record?(_record), do: false

  defp evaluate_record(%{kind: :payment_scope} = record) do
    in_scope =
      Map.get(record, :stores_payment_data, false) or
        Map.get(record, :transmits_payment_data, false) or
        Map.get(record, :processes_payment_data, false)

    reasons =
      if in_scope do
        missing =
          for {field, reason} <- @payment_controls,
              not Map.get(record, field, false),
              do: reason

        missing
        |> add_if(
          Map.get(record, :assessed_compliant, false) and
            not Map.get(record, :security_tested, false),
          :compliance_without_testing
        )
        |> add_unless(Map.get(record, :segmented, false), :scope_unsegmented)
      else
        []
        |> add_unless(Map.get(record, :segmented, false), :scope_unsegmented)
      end

    result(record, reasons, in_scope: in_scope)
  end

  defp evaluate_record(%{kind: :ethics_decision} = record) do
    harms =
      for {field, reason} <- @harm_fields,
          Map.get(record, field, false),
          do: reason

    reasons =
      harms
      |> add_unless(Map.get(record, :protects_society, false), :society_unprotected)
      |> add_unless(Map.get(record, :honest, false), :dishonest)
      |> add_unless(Map.get(record, :legal, false), :unlawful)
      |> add_unless(Map.get(record, :stakeholder_notice, false), :stakeholders_uninformed)
      |> add_unless(Map.get(record, :contracts_observed, false), :contracts_unobserved)
      |> add_unless(Map.get(record, :competent, false), :outside_competence)
      |> add_unless(Map.get(record, :diligent, false), :service_not_diligent)
      |> add_unless(Map.get(record, :preserves_trust, false), :trust_unpreserved)
      |> add_unless(Map.get(record, :advances_profession, false), :profession_unprotected)
      |> add_unless(Map.get(record, :maintains_competence, false), :competence_stale)
      |> conflict_reasons(record)
      |> gray_area_reasons(record)

    result(record, reasons, gray_area: Map.get(record, :gray_area, false))
  end

  defp evaluate_record(%{kind: :policy} = record) do
    missing =
      for {field, reason} <- @policy_components,
          not Map.get(record, field, false),
          do: reason

    reasons =
      missing
      |> add_unless(Map.get(record, :known_to_staff, false), :policy_unknown)
      |> add_unless(Map.get(record, :understood_by_staff, false), :policy_not_understood)
      |> add_unless(
        Map.get(record, :acknowledged_current_version, false),
        :current_version_unacknowledged
      )
      |> add_unless(Map.get(record, :tailored_to_context, false), :policy_copied)
      |> add_if(Map.get(record, :conflicts_with_law, false), :conflicts_with_law)
      |> add_if(
        Map.get(record, :waives_higher_requirement, false),
        :waives_higher_requirement
      )
      |> add_if(
        Map.get(record, :enforcement_expected, false) and
          Map.get(record, :directive_only, false) and
          not Map.get(record, :preventive_control, false),
        :directive_without_prevention
      )

    result(record, reasons, level: Map.get(record, :level, :enterprise))
  end

  defp conflict_reasons(reasons, record) do
    if Map.get(record, :conflict_of_interest, false) do
      reasons
      |> add_unless(Map.get(record, :conflict_disclosed, false), :conflict_undisclosed)
      |> add_unless(Map.get(record, :conflict_separated, false), :conflict_unseparated)
    else
      reasons
    end
  end

  defp gray_area_reasons(reasons, record) do
    if Map.get(record, :gray_area, false) do
      reasons
      |> add_unless(Map.get(record, :ethics_review_route, false), :no_ethics_review)
      |> add_unless(Map.get(record, :case_sanitized, false), :case_unsanitized)
      |> add_unless(Map.get(record, :canon_cited, false), :canon_uncited)
    else
      reasons
    end
  end

  defp result(record, reasons, extra) do
    Map.merge(
      %{
        kind: record.kind,
        decision: decide(reasons),
        reasons: reasons,
        score: max(0, 100 - 10 * length(reasons))
      },
      Map.new(extra)
    )
  end

  @deny_reasons [
    :stored_data_unprotected,
    :transmission_unencrypted,
    :vendor_defaults_present,
    :unauthorized_access,
    :retaliation,
    :piracy,
    :privacy_violation,
    :integrity_violation,
    :safety_harm,
    :unfair_dealing,
    :dishonest,
    :unlawful,
    :outside_competence,
    :conflict_undisclosed,
    :conflicts_with_law,
    :waives_higher_requirement
  ]

  defp decide(reasons) do
    cond do
      Enum.any?(reasons, &(&1 in @deny_reasons)) -> :deny
      reasons == [] -> :allow
      true -> :hold
    end
  end

  defp count_decision(records, decision),
    do: Enum.count(records, &(&1.decision == decision))

  defp add_unless(reasons, true, _reason), do: reasons
  defp add_unless(reasons, false, reason), do: reasons ++ [reason]

  defp add_if(reasons, true, reason), do: reasons ++ [reason]
  defp add_if(reasons, false, _reason), do: reasons
end
