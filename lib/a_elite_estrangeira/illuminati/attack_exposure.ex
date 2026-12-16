defmodule AEliteEstrangeira.Illuminati.AttackExposure do
  @moduledoc """
  Deterministic exposure decision for observed attack incidents.

  Flooding is classified by shape, not volume alone: spoofed
  connection floods, broadcast and echo reflection with
  amplification, slow connection exhaustion and recursive
  process exhaustion are different incidents, and many
  participating sources make the same flood distributed.
  Malware is labelled by trait: a carrier requirement, self
  propagation, an overt function hiding a covert one, and
  central control of many compromised hosts can combine.
  Direction matters: an attacker-initiated path to a listening
  service needs the inbound path allowed, while a
  victim-initiated click, download or message bypasses that
  path and depends on user interaction instead. Targeted
  messages, executive impersonation and secret disclosure
  requests are held or denied until verified out of band, and
  a simulated exercise is never recorded as an incident.
  Unshielded emanations from classified processing are denied.
  Legal routing separates criminal referral, civil action and
  regulatory notification, with the burden of proof and the
  damages that are actually quantified; attribution and
  evidence clarity gate every route. Identifiers are hashed
  only and amounts stay in integer cents.
  """

  @vectors [:service_side, :client_side, :social_engineering, :physical_emanation, :unknown]
  @techniques [
    :syn_flood,
    :broadcast_reflection,
    :udp_echo_reflection,
    :slow_connection_exhaustion,
    :fork_bomb,
    :virus,
    :worm,
    :trojan,
    :botnet,
    :watering_hole,
    :phishing,
    :spear_phishing,
    :whaling,
    :business_email_compromise,
    :secret_disclosure_request,
    :emanations
  ]
  @actions [:none, :click, :open_attachment, :download, :transfer, :disclose_secret]
  @shielding [:none, :partial, :shielded]
  @boolean_fields [
    :listening_service,
    :inbound_path_allowed,
    :user_interaction,
    :carrier_required,
    :self_propagating,
    :overt_function,
    :covert_function,
    :centrally_controlled,
    :simulated,
    :classified_processing,
    :personal_data,
    :authorized_users_only,
    :verified_out_of_band,
    :second_approver,
    :egregious,
    :jurisdiction_known,
    :law_enforcement_referred
  ]
  @money_fields [:actual_loss_cents, :statutory_damages_cents, :legal_fees_cents]
  @max_incidents 64
  @distributed_source_threshold 100

  @spec evaluate(map()) :: {:ok, map()} | {:error, :invalid_request}
  def evaluate(%{} = request) do
    incidents = Map.get(request, :incidents)

    with true <- is_list(incidents) and incidents != [] and length(incidents) <= @max_incidents,
         true <- Enum.all?(incidents, &valid_incident?/1) do
      evaluated = Enum.map(incidents, &evaluate_incident/1)

      {:ok,
       %{
         incidents: evaluated,
         incident_count: length(evaluated),
         distributed_count: Enum.count(evaluated, & &1.distributed),
         denied_count: Enum.count(evaluated, &(&1.decision == :deny)),
         held_count: Enum.count(evaluated, &(&1.decision == :hold)),
         blocked_count: Enum.count(evaluated, &(&1.decision == :blocked)),
         training_count: Enum.count(evaluated, &(&1.decision == :training_exercise)),
         highest_severity: evaluated |> Enum.map(& &1.severity) |> Enum.max(),
         malware_labels: evaluated |> Enum.flat_map(& &1.malware_labels) |> Enum.uniq(),
         legal_routes: evaluated |> Enum.flat_map(& &1.legal.routes) |> Enum.uniq(),
         known_damages_cents: Enum.sum(Enum.map(evaluated, & &1.legal.known_damages_cents)),
         audit: %{
           subject_hash: hash_id(Map.get(request, :subject_id)),
           accountability: :hash_only
         }
       }}
    else
      _ -> {:error, :invalid_request}
    end
  end

  def evaluate(_request), do: {:error, :invalid_request}

  defp evaluate_incident(incident) do
    distributed = distributed?(incident)
    labels = malware_labels(incident)
    severity = severity(incident, distributed)
    {decision, reasons} = decision(incident)

    %{
      vector: incident.vector,
      technique: incident.technique,
      decision: decision,
      reasons: reasons,
      severity: severity,
      band: band(severity),
      distributed: distributed,
      reflection: reflection?(incident),
      amplification_factor: amplification(incident),
      malware_labels: labels,
      controls_missing: controls_missing(incident),
      legal: legal(incident)
    }
  end

  defp decision(incident) do
    cond do
      flag?(incident, :simulated) ->
        {:training_exercise, [:simulated_exercise]}

      incident.technique == :business_email_compromise and
        Map.get(incident, :requested_action, :none) == :transfer and
          not (flag?(incident, :verified_out_of_band) and flag?(incident, :second_approver)) ->
        {:deny, [:executive_impersonation, :out_of_band_verification_required]}

      Map.get(incident, :requested_action, :none) == :disclose_secret ->
        {:deny, [:secret_disclosure_request]}

      incident.technique == :emanations and flag?(incident, :classified_processing) and
          Map.get(incident, :shielding, :none) == :none ->
        {:deny, [:compromising_emanations_unshielded]}

      flag?(incident, :personal_data) and not flag?(incident, :authorized_users_only) ->
        {:deny, [:personal_data_not_restricted]}

      incident.vector == :service_side and flag?(incident, :listening_service) and
          not flag?(incident, :inbound_path_allowed) ->
        {:blocked, [:inbound_path_denied]}

      incident.technique in [:spear_phishing, :whaling, :business_email_compromise] ->
        {:hold, [:targeted_message]}

      incident.technique == :phishing ->
        {:hold, [:unsolicited_message]}

      incident.technique == :emanations and Map.get(incident, :shielding, :none) == :partial ->
        {:hold, [:partial_shielding]}

      true ->
        {:monitor, []}
    end
  end

  defp severity(incident, distributed) do
    base =
      case incident.technique do
        technique
        when technique in [:business_email_compromise, :secret_disclosure_request, :botnet] ->
          8.0

        technique
        when technique in [
               :syn_flood,
               :broadcast_reflection,
               :udp_echo_reflection,
               :fork_bomb,
               :worm,
               :whaling
             ] ->
          7.0

        technique
        when technique in [:spear_phishing, :trojan, :watering_hole, :emanations] ->
          6.0

        _ ->
          5.0
      end

    score = base
    score = if distributed, do: score + 1.5, else: score
    score = score + min(amplification(incident) / 10, 1.0)
    score = if flag?(incident, :classified_processing), do: score + 0.5, else: score
    score = if flag?(incident, :simulated), do: 0.0, else: score

    score |> max(0.0) |> min(10.0) |> round2()
  end

  defp malware_labels(incident) do
    []
    |> add_label(flag?(incident, :carrier_required), :virus)
    |> add_label(flag?(incident, :self_propagating), :worm)
    |> add_label(
      flag?(incident, :overt_function) and flag?(incident, :covert_function),
      :trojan
    )
    |> add_label(flag?(incident, :centrally_controlled), :bot_agent)
  end

  defp add_label(labels, true, label), do: labels ++ [label]
  defp add_label(labels, false, _label), do: labels

  defp controls_missing(incident) do
    []
    |> add_control(
      incident.vector == :service_side and flag?(incident, :inbound_path_allowed),
      :perimeter_path_review
    )
    |> add_control(
      incident.vector == :client_side and flag?(incident, :user_interaction),
      :user_interaction_verification
    )
    |> add_control(
      incident.technique in [:phishing, :spear_phishing, :whaling] and
        not flag?(incident, :verified_out_of_band),
      :out_of_band_verification
    )
    |> add_control(
      incident.technique == :emanations and Map.get(incident, :shielding, :none) != :shielded,
      :emanation_shielding
    )
    |> add_control(
      flag?(incident, :personal_data) and not flag?(incident, :authorized_users_only),
      :authorized_users_only
    )
    |> add_control(not flag?(incident, :jurisdiction_known), :jurisdiction_record)
  end

  defp add_control(controls, true, control), do: controls ++ [control]
  defp add_control(controls, false, _control), do: controls

  defp legal(incident) do
    attribution = Map.get(incident, :attribution_confidence, 0)
    evidence = Map.get(incident, :evidence_clarity, 0)
    actual = Map.get(incident, :actual_loss_cents, 0)
    statutory = Map.get(incident, :statutory_damages_cents, 0)

    fees =
      if flag?(incident, :jurisdiction_known),
        do: Map.get(incident, :legal_fees_cents, 0),
        else: 0

    routes =
      []
      |> add_route(attribution >= 7 and evidence >= 7, :criminal_referral)
      |> add_route(attribution >= 5 and evidence >= 5 and actual > 0, :civil_action)
      |> add_route(flag?(incident, :personal_data), :regulatory_notification)

    %{
      routes: routes,
      burden_of_proof: %{
        criminal_referral: :beyond_reasonable_doubt,
        civil_action: :preponderance_of_evidence
      },
      attribution_confidence: attribution,
      evidence_clarity: evidence,
      law_enforcement_referred: flag?(incident, :law_enforcement_referred),
      damages: %{
        compensatory_cents: actual,
        statutory_cents: statutory,
        punitive_eligible: flag?(incident, :egregious),
        legal_fees_cents: fees
      },
      known_damages_cents: actual + statutory + fees
    }
  end

  defp add_route(routes, true, route), do: routes ++ [route]
  defp add_route(routes, false, _route), do: routes

  defp distributed?(incident) do
    Map.get(incident, :source_count, 1) >= @distributed_source_threshold or
      (incident.technique == :botnet and flag?(incident, :centrally_controlled))
  end

  defp reflection?(incident) do
    incident.technique in [:broadcast_reflection, :udp_echo_reflection] or
      amplification(incident) > 1
  end

  defp amplification(incident), do: Map.get(incident, :amplification_factor, 0) * 1.0

  defp valid_incident?(%{} = incident) do
    Map.get(incident, :vector) in @vectors and
      Map.get(incident, :technique) in @techniques and
      Map.get(incident, :requested_action, :none) in @actions and
      Map.get(incident, :shielding, :none) in @shielding and
      Enum.all?(@boolean_fields, &is_boolean(Map.get(incident, &1, false))) and
      Enum.all?(@money_fields, &money?(Map.get(incident, &1, 0))) and
      source_count?(Map.get(incident, :source_count, 1)) and
      amplification?(Map.get(incident, :amplification_factor, 0)) and
      score?(Map.get(incident, :attribution_confidence, 0)) and
      score?(Map.get(incident, :evidence_clarity, 0))
  end

  defp valid_incident?(_incident), do: false

  defp flag?(incident, field), do: Map.get(incident, field, false)
  defp money?(value), do: is_integer(value) and value >= 0
  defp source_count?(value), do: is_integer(value) and value >= 1
  defp amplification?(value), do: is_number(value) and value >= 0
  defp score?(value), do: is_number(value) and value >= 0 and value <= 10

  defp band(score) when score >= 7.5, do: :critical
  defp band(score) when score >= 5, do: :high
  defp band(score) when score >= 2.5, do: :medium
  defp band(score) when score > 0, do: :low
  defp band(_score), do: :none

  defp round2(value), do: Float.round(value * 1.0, 2)

  defp hash_id(value) when is_binary(value) do
    :crypto.hash(:sha256, value)
    |> Base.encode16(case: :lower)
    |> binary_part(0, 32)
  end

  defp hash_id(_value), do: nil
end
