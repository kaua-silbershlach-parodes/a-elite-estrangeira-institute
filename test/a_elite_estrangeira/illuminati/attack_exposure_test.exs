defmodule AEliteEstrangeira.Illuminati.AttackExposureTest do
  use ExUnit.Case, async: true

  alias AEliteEstrangeira.Illuminati.AttackExposure

  defp incident(overrides \\ %{}) do
    Map.merge(
      %{
        vector: :service_side,
        technique: :syn_flood,
        listening_service: true,
        inbound_path_allowed: true,
        jurisdiction_known: true
      },
      overrides
    )
  end

  defp request(overrides \\ %{}) do
    Map.merge(%{subject_id: "subject-1", incidents: [incident()]}, overrides)
  end

  defp first(result), do: hd(result.incidents)

  test "classifies a single source flood and hashes the subject" do
    assert {:ok, result} = AttackExposure.evaluate(request())
    assert first(result).decision == :monitor
    assert first(result).distributed == false
    assert result.distributed_count == 0
    assert byte_size(result.audit.subject_hash) == 32
    refute result.audit.subject_hash == "subject-1"
  end

  test "many sources make the same flood distributed" do
    assert {:ok, result} =
             AttackExposure.evaluate(request(%{incidents: [incident(%{source_count: 10_000})]}))

    assert first(result).distributed
    assert first(result).severity > 7.0
  end

  test "reflection carries its amplification factor" do
    assert {:ok, result} =
             AttackExposure.evaluate(
               request(%{
                 incidents: [
                   incident(%{technique: :broadcast_reflection, amplification_factor: 8})
                 ]
               })
             )

    assert first(result).reflection
    assert first(result).amplification_factor == 8.0
  end

  test "a denied inbound path blocks a service side attempt" do
    assert {:ok, result} =
             AttackExposure.evaluate(
               request(%{incidents: [incident(%{inbound_path_allowed: false})]})
             )

    assert first(result).decision == :blocked
    assert first(result).reasons == [:inbound_path_denied]
  end

  test "malware labels combine by trait" do
    assert {:ok, result} =
             AttackExposure.evaluate(
               request(%{
                 incidents: [
                   incident(%{
                     vector: :client_side,
                     technique: :worm,
                     self_propagating: true,
                     overt_function: true,
                     covert_function: true,
                     centrally_controlled: true,
                     source_count: 500
                   })
                 ]
               })
             )

    assert first(result).malware_labels == [:worm, :trojan, :bot_agent]
    assert result.malware_labels == [:worm, :trojan, :bot_agent]
  end

  test "a carrier requirement labels a virus" do
    assert {:ok, result} =
             AttackExposure.evaluate(
               request(%{
                 incidents: [
                   incident(%{vector: :client_side, technique: :virus, carrier_required: true})
                 ]
               })
             )

    assert first(result).malware_labels == [:virus]
  end

  test "targeted messages are held and generic phishing is held" do
    assert {:ok, result} =
             AttackExposure.evaluate(
               request(%{
                 incidents: [
                   incident(%{vector: :client_side, technique: :spear_phishing}),
                   incident(%{vector: :client_side, technique: :phishing})
                 ]
               })
             )

    assert result.held_count == 2
    assert Enum.at(result.incidents, 0).severity > Enum.at(result.incidents, 1).severity
  end

  test "executive impersonation transfer needs verification and a second approver" do
    bec =
      incident(%{
        vector: :social_engineering,
        technique: :business_email_compromise,
        requested_action: :transfer
      })

    assert {:ok, denied} = AttackExposure.evaluate(request(%{incidents: [bec]}))
    assert first(denied).decision == :deny

    verified = Map.merge(bec, %{verified_out_of_band: true, second_approver: true})
    assert {:ok, allowed} = AttackExposure.evaluate(request(%{incidents: [verified]}))
    refute first(allowed).decision == :deny
  end

  test "a secret disclosure request is denied" do
    assert {:ok, result} =
             AttackExposure.evaluate(
               request(%{
                 incidents: [
                   incident(%{
                     vector: :social_engineering,
                     technique: :secret_disclosure_request,
                     requested_action: :disclose_secret
                   })
                 ]
               })
             )

    assert first(result).decision == :deny
    assert first(result).reasons == [:secret_disclosure_request]
  end

  test "a simulated exercise is never an incident" do
    assert {:ok, result} =
             AttackExposure.evaluate(
               request(%{
                 incidents: [
                   incident(%{vector: :client_side, technique: :phishing, simulated: true})
                 ]
               })
             )

    assert first(result).decision == :training_exercise
    assert first(result).severity == 0.0
    assert result.training_count == 1
  end

  test "unshielded classified emanations are denied and shielded ones are not" do
    base =
      incident(%{
        vector: :physical_emanation,
        technique: :emanations,
        classified_processing: true
      })

    assert {:ok, denied} = AttackExposure.evaluate(request(%{incidents: [base]}))
    assert first(denied).decision == :deny

    shielded = Map.put(base, :shielding, :shielded)
    assert {:ok, allowed} = AttackExposure.evaluate(request(%{incidents: [shielded]}))
    assert first(allowed).decision == :monitor
  end

  test "unrestricted personal data is denied and routed to notification" do
    assert {:ok, result} =
             AttackExposure.evaluate(request(%{incidents: [incident(%{personal_data: true})]}))

    assert first(result).decision == :deny
    assert :regulatory_notification in first(result).legal.routes
  end

  test "legal routes need attribution and evidence and quantify known damages" do
    strong =
      incident(%{
        attribution_confidence: 8,
        evidence_clarity: 8,
        actual_loss_cents: 100_000,
        statutory_damages_cents: 50_000,
        legal_fees_cents: 25_000,
        egregious: true
      })

    assert {:ok, result} = AttackExposure.evaluate(request(%{incidents: [strong]}))
    legal = first(result).legal
    assert legal.routes == [:criminal_referral, :civil_action]
    assert legal.burden_of_proof.criminal_referral == :beyond_reasonable_doubt
    assert legal.burden_of_proof.civil_action == :preponderance_of_evidence
    assert legal.damages.punitive_eligible
    assert legal.known_damages_cents == 175_000
    assert result.known_damages_cents == 175_000
  end

  test "weak attribution opens no legal route" do
    weak = incident(%{attribution_confidence: 2, evidence_clarity: 2, actual_loss_cents: 100_000})

    assert {:ok, result} = AttackExposure.evaluate(request(%{incidents: [weak]}))
    assert first(result).legal.routes == []
  end

  test "invalid requests are rejected" do
    assert {:error, :invalid_request} = AttackExposure.evaluate(%{})
    assert {:error, :invalid_request} = AttackExposure.evaluate(request(%{incidents: []}))

    assert {:error, :invalid_request} =
             AttackExposure.evaluate(request(%{incidents: [incident(%{technique: :luck})]}))

    assert {:error, :invalid_request} =
             AttackExposure.evaluate(request(%{incidents: [incident(%{source_count: 0})]}))

    assert {:error, :invalid_request} = AttackExposure.evaluate("nope")
  end
end
