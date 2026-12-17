defmodule AEliteEstrangeira.Illuminati.AccessControlTest do
  use ExUnit.Case, async: true

  alias AEliteEstrangeira.Illuminati.AccessControl

  @base %{
    subject_id: "operator-1",
    factor_categories: [:know, :have],
    granted_scopes: [:read_alerts, :revoke_session],
    requested_scopes: [:revoke_session],
    required_scopes: [:revoke_session],
    critical: true,
    approver_id: "operator-2",
    objective: :confidentiality
  }

  @port %{
    supplicant_present: true,
    authenticator_present: true,
    authentication_server_present: true,
    authenticated: true,
    eap_method: :eap_tls,
    patches_current: true,
    antivirus_current: true,
    firewall_enabled: true,
    remediation_available: true
  }

  @account %{
    identity_verified: true,
    need_confirmed: true,
    review_current: true,
    inconsistencies_checked: true,
    log_success: true,
    log_failure: true,
    resource_value: :sensitive,
    revocation_required: false,
    access_revoked: false,
    sessions_revoked: false
  }

  test "allows a critical action with multi-factor proof and a second approver" do
    assert {:ok, result} = AccessControl.evaluate(@base)
    assert result.decision == :allow
    assert result.reasons == []
    assert result.multi_factor
    assert result.opposing_threat == :disclosure
    assert result.audit.accountability == :hash_only
    assert result.audit.subject_hash != @base.subject_id
    assert result.audit.approver_hash != @base.approver_id
  end

  test "denies excess privilege beyond the minimum necessary" do
    request = %{@base | requested_scopes: [:revoke_session, :read_alerts]}

    assert {:ok, result} = AccessControl.evaluate(request)
    assert result.decision == :deny
    assert :excess_privilege in result.reasons
    assert result.excess_scopes == [:read_alerts]
  end

  test "denies self-approval on a critical action" do
    assert {:ok, result} = AccessControl.evaluate(%{@base | approver_id: "operator-1"})
    assert result.decision == :deny
    assert :separation_of_duties in result.reasons
  end

  test "denies a critical action proven by a single factor category" do
    request = %{@base | factor_categories: [:know, :know]}

    assert {:ok, result} = AccessControl.evaluate(request)
    assert result.decision == :deny
    assert :multi_factor_required in result.reasons
    refute result.multi_factor
  end

  test "identification without authentication grants nothing" do
    request = %{@base | factor_categories: [], critical: false, approver_id: nil}

    assert {:ok, result} = AccessControl.evaluate(request)
    assert result.decision == :deny
    assert :missing_authentication in result.reasons
  end

  test "rejects malformed requests" do
    assert {:error, :invalid_request} = AccessControl.evaluate(%{factor_categories: [:luck]})
    assert {:error, :invalid_request} = AccessControl.evaluate(%{objective: :speed})
    assert {:error, :invalid_request} = AccessControl.evaluate("operator-1")
  end

  test "catalogs factors actions posture lifecycle and roadmap" do
    assert AccessControl.factor_categories() == [:know, :have, :are, :somewhere]
    assert AccessControl.actions() == [:read, :write, :execute]

    assert AccessControl.posture_checks() == [
             :patches_current,
             :antivirus_current,
             :firewall_enabled
           ]

    assert AccessControl.lifecycle_stages() == [
             :administration,
             :maintenance,
             :monitoring,
             :revocation
           ]

    assert :authorization_mechanisms in AccessControl.iam_roadmap()
  end

  test "ranks extensible authentication methods by mutual proof and tunnel" do
    assert AccessControl.eap_methods() == [
             :leap,
             :eap_md5,
             :eap_fast,
             :peap,
             :eap_ttls,
             :eap_tls
           ]

    assert {:ok, md5} = AccessControl.eap_method_profile(:eap_md5)
    refute md5.mutual_authentication
    assert :man_in_the_middle in md5.risks
    assert {:ok, tls} = AccessControl.eap_method_profile(:eap_tls)
    assert tls.mutual_authentication
    assert tls.client_certificate_required
    assert tls.strength > md5.strength
    assert {:error, :unknown_eap_method} = AccessControl.eap_method_profile(:pap)
  end

  test "flawed and one-way methods never admit and sensitive needs a tunnel" do
    refute AccessControl.eap_method_acceptable?(:leap)
    refute AccessControl.eap_method_acceptable?(:eap_md5)
    assert AccessControl.eap_method_acceptable?(:eap_fast)
    refute AccessControl.eap_method_acceptable?(:eap_fast, :sensitive)
    assert AccessControl.eap_method_acceptable?(:peap, :sensitive)
    assert AccessControl.eap_method_acceptable?(:eap_ttls, :sensitive)
    assert AccessControl.eap_method_acceptable?(:eap_tls, :sensitive)
    refute AccessControl.eap_method_acceptable?(:unknown, :sensitive)
  end

  test "tunneled password methods drop the client certificate requirement" do
    assert {:ok, ttls} = AccessControl.eap_method_profile(:eap_ttls)
    refute ttls.client_certificate_required
    assert ttls.server_certificate_required
    assert ttls.protected_tunnel
    assert ttls.credential == :inner_password
    assert {:ok, fast} = AccessControl.eap_method_profile(:eap_fast)
    assert fast.credential == :protected_access_credential
  end

  test "authenticated endpoint with sound posture is granted network access" do
    assert {:ok, result} = AccessControl.port_admission(@port)
    assert result.decision == :grant
    assert result.segment == :production
    assert result.layer3_access
    assert result.authenticator_role == :pass_through
    assert result.authentication_server_decides
    assert result.failed_posture_checks == []
  end

  test "unauthenticated port passes only authentication traffic" do
    assert {:ok, result} = AccessControl.port_admission(%{@port | authenticated: false})
    assert result.decision == :deny
    assert :unauthenticated in result.reasons
    assert result.allowed_traffic == [:eapol_only]
    refute result.layer3_access
  end

  test "missing supplicant authenticator or server denies admission" do
    record = %{@port | supplicant_present: false, authentication_server_present: false}
    assert {:ok, result} = AccessControl.port_admission(record)
    assert result.decision == :deny
    assert :supplicant_missing in result.reasons
    assert :authentication_server_missing in result.reasons
  end

  test "weak authentication method denies even an authenticated endpoint" do
    assert {:ok, result} = AccessControl.port_admission(%{@port | eap_method: :eap_md5})
    assert result.decision == :deny
    assert :eap_method_too_weak in result.reasons
  end

  test "posture failure quarantines to remediation instead of full access" do
    record = %{@port | patches_current: false, antivirus_current: false}
    assert {:ok, result} = AccessControl.port_admission(record)
    assert result.decision == :quarantine
    assert result.segment == :isolated_vlan
    refute result.layer3_access
    assert result.failed_posture_checks == [:patches_current, :antivirus_current]
    assert result.remediation_services == [:patches, :antivirus_updates]
    assert result.allowed_traffic == [:remediation_only]
  end

  test "firewall failure alone quarantines and no remediation means none offered" do
    record = %{@port | firewall_enabled: false, remediation_available: false}
    assert {:ok, result} = AccessControl.port_admission(record)
    assert result.decision == :quarantine
    assert result.failed_posture_checks == [:firewall_enabled]
    assert result.remediation_services == []
  end

  test "rejects malformed port records" do
    assert {:error, :invalid_request} = AccessControl.port_admission(%{eap_method: :pap})
    assert {:error, :invalid_request} = AccessControl.port_admission(%{authenticated: "yes"})
    assert {:error, :invalid_request} = AccessControl.port_admission("port")
  end

  test "sound account lifecycle stays active" do
    assert {:ok, result} = AccessControl.provisioning_lifecycle(@account)
    assert result.state == :active
    assert result.reasons == []
    assert result.success_logging_required
    assert result.failure_logging_required
    assert result.review_on_transfer_or_duty_change
  end

  test "unverified identity and unneeded account block administration" do
    account = %{@account | identity_verified: false, need_confirmed: false}
    assert {:ok, result} = AccessControl.provisioning_lifecycle(account)
    assert result.state == :attention_required
    assert :identity_not_verified in result.reasons
    assert :account_not_required in result.reasons
  end

  test "stale maintenance review and unchecked data need attention" do
    account = %{@account | review_current: false, inconsistencies_checked: false}
    assert {:ok, result} = AccessControl.provisioning_lifecycle(account)
    assert :maintenance_review_overdue in result.reasons
    assert :account_data_unchecked in result.reasons
  end

  test "sensitive resources log success and failure public ones need not" do
    account = %{@account | log_success: false, log_failure: false}
    assert {:ok, sensitive} = AccessControl.provisioning_lifecycle(account)
    assert :successful_access_unlogged in sensitive.reasons
    assert :failed_access_unlogged in sensitive.reasons

    public = %{account | resource_value: :public}
    assert {:ok, result} = AccessControl.provisioning_lifecycle(public)
    assert result.state == :active
    refute result.success_logging_required
  end

  test "revocation completes only when access and sessions are revoked" do
    pending = %{@account | revocation_required: true}
    assert {:ok, result} = AccessControl.provisioning_lifecycle(pending)
    assert result.state == :attention_required
    assert :revocation_pending in result.reasons
    assert :sessions_not_revoked in result.reasons

    done = %{pending | access_revoked: true, sessions_revoked: true}
    assert {:ok, revoked} = AccessControl.provisioning_lifecycle(done)
    assert revoked.state == :revoked
    assert revoked.reasons == []
  end

  test "rejects malformed lifecycle records" do
    assert {:error, :invalid_request} =
             AccessControl.provisioning_lifecycle(%{resource_value: :priceless})

    assert {:error, :invalid_request} = AccessControl.provisioning_lifecycle([])
  end

  test "unique unshared tracked identity supports accountability" do
    identity = %{
      unique: true,
      descriptive: false,
      shared: false,
      generic: false,
      tracked: true,
      naming_standard: true
    }

    assert {:ok, result} = AccessControl.identity_quality(identity)
    assert result.verdict == :sound
    assert result.accountability_possible
    refute result.identification_is_proof
  end

  test "shared generic descriptive identity negates accountability" do
    identity = %{
      unique: false,
      descriptive: true,
      shared: true,
      generic: true,
      tracked: false,
      naming_standard: false
    }

    assert {:ok, result} = AccessControl.identity_quality(identity)
    assert result.verdict == :weak
    refute result.accountability_possible
    assert :identity_shared in result.reasons
    assert :identity_generic in result.reasons
    assert :identity_descriptive in result.reasons
  end

  test "complete identification authentication authorization accountability allows" do
    record = %{
      identified: true,
      authenticated: true,
      authorized: true,
      accountability_logged: true,
      shared_account: false
    }

    assert {:ok, result} = AccessControl.aaa_chain(record)
    assert result.decision == :allow
    assert result.stages.accountability
  end

  test "authorization before authentication and shared accounts deny" do
    record = %{
      identified: true,
      authenticated: false,
      authorized: true,
      accountability_logged: true,
      shared_account: true
    }

    assert {:ok, result} = AccessControl.aaa_chain(record)
    assert result.decision == :deny
    assert :authorization_before_authentication in result.reasons
    assert :shared_account_negates_accountability in result.reasons
    refute result.stages.accountability
  end

  test "factor profiles carry cost loss privacy and reader tradeoffs" do
    assert {:ok, know} = AccessControl.factor_profile(:know)
    assert know.cost == :low
    assert :written_down in know.weaknesses
    assert {:ok, have} = AccessControl.factor_profile(:have)
    assert have.reader_required
    assert :lost in have.weaknesses
    assert {:ok, are} = AccessControl.factor_profile(:are)
    assert are.privacy_risk == :high
    assert are.enrollment_required
    assert {:ok, somewhere} = AccessControl.factor_profile(:somewhere)
    refute somewhere.standalone_sufficient
    assert somewhere.combination_required
    assert {:error, :unknown_factor_category} = AccessControl.factor_profile(:luck)
  end

  test "distinct factor categories combine and duplicates do not" do
    assert {:ok, multi} = AccessControl.factor_combination([:know, :have], :sensitive)
    assert multi.decision == :allow
    assert multi.multi_factor
    assert multi.assurance == :multi
    assert multi.balance == [:cost, :accuracy, :user_acceptance]

    assert {:ok, duplicate} = AccessControl.factor_combination([:know, :know], :sensitive)
    assert duplicate.decision == :deny
    assert :multi_factor_required in duplicate.reasons
    assert :knowledge_alone_too_weak in duplicate.reasons
  end

  test "location alone never authenticates but strengthens a combination" do
    assert {:ok, alone} = AccessControl.factor_combination([:somewhere])
    assert alone.decision == :deny
    assert :location_alone_insufficient in alone.reasons

    assert {:ok, combined} =
             AccessControl.factor_combination([:have, :somewhere], :sensitive)

    assert combined.decision == :allow
    assert combined.categories == [:have, :somewhere]
  end

  test "biometric plus knowledge satisfies sensitive combination" do
    assert {:ok, result} = AccessControl.factor_combination([:are, :know], :sensitive)
    assert result.decision == :allow
    assert result.distinct_categories == 2
  end

  test "rejects malformed factor combinations" do
    assert {:error, :invalid_request} = AccessControl.factor_combination([:luck])
    assert {:error, :invalid_request} = AccessControl.factor_combination([:know], :extreme)
    assert {:error, :invalid_request} = AccessControl.factor_combination(:know)
  end

  test "read write execute authorization is deny by default least privilege" do
    request = %{
      granted_actions: [:read, :write],
      required_actions: [:read],
      requested_action: :read
    }

    assert {:ok, result} = AccessControl.authorize_action(request)
    assert result.decision == :allow
    assert result.deny_by_default
    assert result.least_privilege
  end

  test "ungranted execute and excess write both deny" do
    request = %{
      granted_actions: [:read, :write],
      required_actions: [:read],
      requested_action: :execute
    }

    assert {:ok, result} = AccessControl.authorize_action(request)
    assert result.decision == :deny
    assert :action_not_granted in result.reasons
    assert :excess_privilege in result.reasons

    excess = %{request | requested_action: :write}
    assert {:ok, excess_result} = AccessControl.authorize_action(excess)
    assert excess_result.reasons == [:excess_privilege]
  end

  test "rejects malformed action requests" do
    assert {:error, :invalid_request} =
             AccessControl.authorize_action(%{requested_action: :delete})

    assert {:error, :invalid_request} =
             AccessControl.authorize_action(%{
               granted_actions: [:fly],
               requested_action: :read
             })
  end
end
