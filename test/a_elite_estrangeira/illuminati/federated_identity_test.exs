defmodule AEliteEstrangeira.Illuminati.FederatedIdentityTest do
  use ExUnit.Case, async: true

  alias AEliteEstrangeira.Illuminati.FederatedIdentity

  defp ticket(overrides \\ %{}) do
    Map.merge(
      %{
        cipher: :aes256,
        issued_at: 1_000,
        expires_at: 5_000,
        now: 2_000,
        authenticator_at: 2_000,
        mutual_authentication: true,
        sensitive_fields_cleartext: false,
        center_redundant: true,
        center_available: true,
        new_authentication: true
      },
      overrides
    )
  end

  defp federation(overrides \\ %{}) do
    Map.merge(
      %{
        protocol: :saml,
        assertion_lifetime_seconds: 120,
        linked_relying_parties: 3,
        https_endpoints: true,
        assertion_one_time: true,
        audience_bound: true,
        state_bound: true,
        nonce_bound: true,
        csrf_protection: true,
        dual_factor: true,
        encryption_in_transit: true,
        encryption_at_rest: true,
        phishing_resistant: true
      },
      overrides
    )
  end

  test "scope separates single enterprise from cross organization" do
    assert FederatedIdentity.classify_scope("institute", "institute") ==
             %{scope: :single_enterprise, federated: false}

    assert FederatedIdentity.classify_scope("institute", "partner") ==
             %{scope: :cross_organization, federated: true}

    assert FederatedIdentity.classify_scope("", "partner") == {:error, :invalid_request}
  end

  test "consumer role and delivery point follow the protocol" do
    assert FederatedIdentity.consumer_role(:saml) == :service_provider
    assert FederatedIdentity.consumer_role(:openid) == :relying_party
    assert FederatedIdentity.delivery_point(:saml) == :assertion_consumer_service
    assert FederatedIdentity.delivery_point(:openid) == :redirect
    assert FederatedIdentity.consumer_role(:unknown) == {:error, :unknown_protocol}
  end

  test "valid saml flow is accepted" do
    result =
      FederatedIdentity.validate_flow(%{
        protocol: :saml,
        steps: [:request, :authenticate_at_provider, :assertion_consumer_service, :grant],
        assertion_present: true,
        authorization_attributes_present: true
      })

    assert result.decision == :accept
    assert result.reasons == []
    assert result.authorization_attributes_present
  end

  test "grant before provider authentication is rejected" do
    result =
      FederatedIdentity.validate_flow(%{
        protocol: :openid,
        steps: [:request, :grant, :authenticate_at_provider, :redirect],
        assertion_present: true
      })

    assert result.decision == :reject
    assert :grant_before_authentication in result.reasons
  end

  test "delivery without assertion is rejected" do
    result =
      FederatedIdentity.validate_flow(%{
        protocol: :openid,
        steps: [:request, :authenticate_at_provider, :redirect, :grant],
        assertion_present: false
      })

    assert :missing_assertion in result.reasons
  end

  test "privilege decision needs authentication and attributes" do
    assert FederatedIdentity.privilege_decision(%{
             authenticated: false,
             required_attributes: [:operator],
             granted_attributes: [:operator]
           }).decision == :deny

    denied =
      FederatedIdentity.privilege_decision(%{
        authenticated: true,
        required_attributes: [:operator, :auditor],
        granted_attributes: [:operator]
      })

    assert denied.decision == :deny
    assert denied.missing_attributes == [:auditor]

    assert FederatedIdentity.privilege_decision(%{
             authenticated: true,
             required_attributes: [:operator],
             granted_attributes: [:operator, :auditor]
           }).decision == :allow
  end

  test "sound ticket is accepted with no reasons" do
    result = FederatedIdentity.ticket_assessment(ticket())
    assert result.decision == :accept
    assert result.severity == :none
    assert result.reasons == []
  end

  test "weak cipher and cleartext field are critical" do
    result =
      FederatedIdentity.ticket_assessment(
        ticket(%{cipher: :des, sensitive_fields_cleartext: true})
      )

    assert result.severity == :critical
    assert :weak_cipher in result.reasons
    assert :cleartext_sensitive_field in result.reasons
  end

  test "expired and excessive lifetime tickets are rejected" do
    assert :expired_ticket in FederatedIdentity.ticket_assessment(ticket(%{now: 5_000})).reasons

    long = FederatedIdentity.ticket_assessment(ticket(%{expires_at: 100_000}))
    assert :excessive_lifetime in long.reasons
  end

  test "authenticator at clock boundary passes and beyond fails" do
    assert FederatedIdentity.ticket_assessment(ticket(%{authenticator_at: 1_700})).decision ==
             :accept

    assert :authenticator_outside_window in FederatedIdentity.ticket_assessment(
             ticket(%{authenticator_at: 1_699})
           ).reasons
  end

  test "seen authenticator hash is replay" do
    result =
      FederatedIdentity.ticket_assessment(
        ticket(%{authenticator_hash: "hash-a", seen_authenticator_hashes: ["hash-a"]})
      )

    assert :authenticator_replay in result.reasons
    assert result.decision == :reject
  end

  test "missing mutual authentication and center risks are named" do
    result =
      FederatedIdentity.ticket_assessment(
        ticket(%{mutual_authentication: false, center_redundant: false})
      )

    assert :missing_mutual_authentication in result.reasons
    assert :center_single_point_of_failure in result.reasons

    unavailable =
      FederatedIdentity.ticket_assessment(ticket(%{center_available: false}))

    assert :center_unavailable in unavailable.reasons
  end

  test "mutual proof is the timestamp plus one" do
    assert FederatedIdentity.mutual_proof(2_000, 2_001).decision == :accept
    assert FederatedIdentity.mutual_proof(2_000, 2_000).decision == :reject
    assert FederatedIdentity.mutual_proof("x", 1) == {:error, :invalid_request}
  end

  test "biometric selection balances error rates" do
    result =
      FederatedIdentity.biometric_selection(%{
        false_accept_rate: 0.0001,
        false_reject_rate: 0.0001,
        enrollment_seconds: 30,
        throughput_per_minute: 30,
        acceptability_score: 0.9
      })

    assert result.error_balance == :balanced
    assert result.recommendation == :adopt
  end

  test "biometric selection flags operation and cost problems" do
    result =
      FederatedIdentity.biometric_selection(%{
        false_accept_rate: 0.01,
        false_reject_rate: 0.2,
        enrollment_seconds: 180,
        throughput_per_minute: 5,
        acceptability_score: 0.4,
        sensitivity: :low,
        total_cost_band: :high,
        vendor_lab_figures_only: true
      })

    assert result.recommendation == :reject_modality
    assert :slow_enrollment in result.reasons
    assert :low_throughput in result.reasons
    assert :cost_exceeds_sensitivity in result.reasons
    assert :vendor_lab_figures_only in result.reasons
  end

  test "invalid biometric rates are rejected" do
    assert FederatedIdentity.biometric_selection(%{
             false_accept_rate: 2,
             false_reject_rate: 0.1,
             enrollment_seconds: 10,
             throughput_per_minute: 10
           }) == {:error, :invalid_rate}
  end

  test "credential sprawl recommends centralization" do
    result =
      FederatedIdentity.credential_sprawl(%{
        separate_credentials: 12,
        systems: 12,
        secrets_written_down: true
      })

    assert result.recommendation == :centralize_authentication
    assert :secrets_written_down in result.reasons
  end

  test "directory plaintext is critical and outage denies new access only" do
    result =
      FederatedIdentity.directory_assessment(%{
        encrypted_transport: false,
        redundant: true,
        central_credential_source: true,
        available: false
      })

    assert result.severity == :critical
    assert result.new_authentication == :deny
    assert result.existing_session == :valid_until_expiry
  end

  test "idle session locks then terminates at the limits" do
    assert FederatedIdentity.idle_policy(%{idle_seconds: 299}).decision == :active
    assert FederatedIdentity.idle_policy(%{idle_seconds: 300}).decision == :lock_screen

    assert FederatedIdentity.idle_policy(%{idle_seconds: 600}).decision ==
             :terminate_session
  end

  test "idle limits too long for sensitive public use are flagged" do
    result =
      FederatedIdentity.idle_policy(%{
        idle_seconds: 10,
        sensitivity: :high,
        public_area: true,
        lock_after_seconds: 900,
        terminate_after_seconds: 3_600
      })

    assert :idle_limits_too_long in result.reasons
  end

  test "sound federation has no reasons and a revocation response" do
    result = FederatedIdentity.federation_assessment(federation())
    assert result.severity == :none
    assert result.reasons == []
    assert result.compromise_response == [:revoke_at_provider, :sweep_relying_party_sessions]
  end

  test "federation gaps name replay transport and blast radius" do
    result =
      FederatedIdentity.federation_assessment(
        federation(%{
          https_endpoints: false,
          assertion_one_time: false,
          assertion_lifetime_seconds: 3_600,
          audience_bound: false,
          csrf_protection: false,
          dual_factor: false,
          encryption_at_rest: false,
          linked_relying_parties: 50,
          phishing_resistant: false
        })
      )

    assert result.severity == :critical
    assert :replayable_assertion in result.reasons
    assert :plaintext_identifier in result.reasons
    assert :large_blast_radius in result.reasons
    assert :missing_dual_factor in result.reasons
    assert :missing_encryption in result.reasons
  end

  test "evaluate combines sections without echoing raw values" do
    result =
      FederatedIdentity.evaluate(%{
        ticket: ticket(%{authenticator_hash: "hash-secret", seen_authenticator_hashes: []}),
        federation: federation(),
        idle: %{idle_seconds: 700}
      })

    assert :session_past_termination in result.reasons
    refute inspect(result) =~ "hash-secret"
  end

  test "invalid requests are rejected" do
    assert FederatedIdentity.ticket_assessment(%{}) == {:error, :invalid_request}
    assert FederatedIdentity.evaluate(%{}) == {:error, :invalid_request}
    assert FederatedIdentity.validate_flow(:nope) == {:error, :invalid_request}
  end
end
