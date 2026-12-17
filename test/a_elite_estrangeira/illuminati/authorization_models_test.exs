defmodule AEliteEstrangeira.Illuminati.AuthorizationModelsTest do
  use ExUnit.Case, async: true

  alias AEliteEstrangeira.Illuminati.AuthorizationModels

  defp monitor(overrides \\ %{}) do
    Map.merge(
      %{
        subject_kind: :user,
        object_kind: :file,
        action: :read,
        clearance: :secret,
        classification: :confidential,
        subject_categories: [:finance, :audit],
        object_categories: [:finance],
        granted_actions: [:read, :write]
      },
      overrides
    )
  end

  defp entries do
    [
      %{subject_hash: "s1", object_hash: "o1", actions: [:read, :write]},
      %{subject_hash: "s1", object_hash: "o2", actions: [:read]},
      %{subject_hash: "s2", object_hash: "o1", actions: [:read, :execute]}
    ]
  end

  test "catalogs are closed and complete" do
    assert :mandatory in AuthorizationModels.models()
    assert :attribute_based in AuthorizationModels.models()
    assert AuthorizationModels.actions() == [:read, :write, :execute]
    assert AuthorizationModels.label_levels().top_secret == 4
  end

  test "reference monitor allows labeled permitted interaction" do
    assert {:ok, result} = AuthorizationModels.reference_monitor(monitor())
    assert result.decision == :allow
    assert result.deny_by_default
    assert result.labels_in_addition_to_permissions
  end

  test "labels deny even when permission exists" do
    request = monitor(%{clearance: :internal, classification: :secret})
    assert {:ok, result} = AuthorizationModels.reference_monitor(request)
    assert result.decision == :deny
    assert :clearance_below_classification in result.reasons
  end

  test "need to know is separate from clearance" do
    request = monitor(%{object_categories: [:legal]})
    assert {:ok, result} = AuthorizationModels.reference_monitor(request)
    assert result.reasons == [:need_to_know_not_met]
  end

  test "monitor must be always invoked tamper proof and verifiable" do
    request = monitor(%{always_invoked: false, tamper_proof: false, verifiable: false})
    assert {:ok, result} = AuthorizationModels.reference_monitor(request)
    assert :monitor_not_always_invoked in result.reasons
    assert :monitor_not_tamper_proof in result.reasons
    assert :monitor_not_verifiable in result.reasons
  end

  test "ungranted action denies by default" do
    assert {:ok, result} =
             AuthorizationModels.reference_monitor(monitor(%{action: :execute}))

    assert result.reasons == [:action_not_granted]
  end

  test "matrix column is acl and row is capability table" do
    request = %{
      entries: entries(),
      subject_hash: "s1",
      object_hash: "o1",
      action: :write
    }

    assert {:ok, result} = AuthorizationModels.matrix_decision(request)
    assert result.decision == :allow
    assert length(result.acl) == 2
    assert length(result.capability_table) == 2
  end

  test "matrix missing entry denies" do
    request = %{
      entries: entries(),
      subject_hash: "s2",
      object_hash: "o2",
      action: :read
    }

    assert {:ok, result} = AuthorizationModels.matrix_decision(request)
    assert result.decision == :deny
    assert result.granted_actions == []
  end

  test "capability only attenuates for launched program" do
    request = %{subject_actions: [:read, :execute], program_actions: [:read]}
    assert {:ok, result} = AuthorizationModels.capability_attenuation(request)
    assert result.decision == :allow
    assert result.effective_actions == [:read]
  end

  test "capability escalation is denied and trimmed" do
    request = %{subject_actions: [:read], program_actions: [:read, :write]}
    assert {:ok, result} = AuthorizationModels.capability_attenuation(request)
    assert result.decision == :deny
    assert result.excess_actions == [:write]
    assert result.effective_actions == [:read]
  end

  test "mandatory access allows vetted labeled dominance" do
    request = %{
      clearance: :secret,
      classification: :confidential,
      subject_categories: [:finance],
      object_categories: [:finance],
      subject_vetted: true,
      object_labeled: true
    }

    assert {:ok, result} = AuthorizationModels.mandatory_access(request)
    assert result.decision == :allow
    assert result.system_enforced
    refute result.owner_override
    refute result.administrator_override
  end

  test "mandatory access cannot be overridden upward" do
    request = %{
      clearance: :internal,
      classification: :top_secret,
      subject_vetted: true,
      object_labeled: true
    }

    assert {:ok, result} = AuthorizationModels.mandatory_access(request)
    assert result.decision == :deny
    assert :clearance_below_classification in result.reasons
  end

  test "discretionary owner grant with expiry allows low data" do
    request = %{
      classification: :internal,
      granted_actions: [:read],
      grantor_is_owner: true,
      expires_in_days: 30
    }

    assert {:ok, result} = AuthorizationModels.discretionary_grant(request)
    assert result.decision == :allow
    assert result.audit_required
  end

  test "sensitive discretionary grant needs central approval and justification" do
    request = %{
      classification: :secret,
      granted_actions: [:read],
      grantor_is_owner: true,
      expires_in_days: 30
    }

    assert {:ok, result} = AuthorizationModels.discretionary_grant(request)
    assert result.decision == :deny
    assert :central_approval_required in result.reasons
    assert :justification_required in result.reasons
  end

  test "discretionary grant without expiry or owner denies" do
    request = %{
      classification: :public,
      granted_actions: [:read],
      grantor_is_owner: false
    }

    assert {:ok, result} = AuthorizationModels.discretionary_grant(request)
    assert :grantor_not_owner in result.reasons
    assert :expiry_required in result.reasons
  end

  test "rbac maturity spectrum scores direct to job function" do
    assert {:ok, low} = AuthorizationModels.rbac_maturity(:non_rbac)
    assert low.score == 0
    assert low.direct_acl
    assert {:ok, full} = AuthorizationModels.rbac_maturity(:full_rbac)
    assert full.score == 3
    assert full.job_function_dictated
    assert {:error, :invalid_request} = AuthorizationModels.rbac_maturity(:unknown)
  end

  test "role decision grants through central role permission" do
    request = %{
      subject_roles: [:analyst],
      action: :read,
      object_hash: "o1",
      role_permissions: [
        %{role: :analyst, object_hash: "o1", actions: [:read]},
        %{role: :admin, object_hash: "o1", actions: [:write]}
      ]
    }

    assert {:ok, result} = AuthorizationModels.role_decision(request)
    assert result.decision == :allow
    assert result.central_authority
  end

  test "role conflict denies even with permission" do
    request = %{
      subject_roles: [:requester, :approver],
      action: :write,
      object_hash: "o1",
      role_permissions: [%{role: :approver, object_hash: "o1", actions: [:write]}],
      conflicting_role_pairs: [{:requester, :approver}]
    }

    assert {:ok, result} = AuthorizationModels.role_decision(request)
    assert result.decision == :deny
    assert :separation_of_duties_conflict in result.reasons
  end

  defp attributes(overrides \\ %{}) do
    Map.merge(
      %{
        clearance: :secret,
        classification: :confidential,
        origin: :vpn,
        allowed_origins: [:vpn, :api],
        hour: 10,
        window_start_hour: 8,
        window_end_hour: 18,
        mfa_verified: true,
        personal_device: false
      },
      overrides
    )
  end

  test "attribute decision allows compliant context" do
    assert {:ok, result} = AuthorizationModels.attribute_decision(attributes())
    assert result.decision == :allow
  end

  test "missing mfa steps up instead of hard deny" do
    assert {:ok, result} =
             AuthorizationModels.attribute_decision(attributes(%{mfa_verified: false}))

    assert result.decision == :step_up
    assert result.reasons == [:mfa_required]
  end

  test "attribute decision denies bad origin time place and stale data" do
    request =
      attributes(%{
        origin: :web,
        hour: 23,
        geolocation_allowed: false,
        attributes_fresh: false
      })

    assert {:ok, result} = AuthorizationModels.attribute_decision(request)
    assert result.decision == :deny
    assert :origin_not_allowed in result.reasons
    assert :outside_time_window in result.reasons
    assert :geolocation_not_allowed in result.reasons
    assert :stale_attributes in result.reasons
  end

  test "content above clearance denies regardless of identity" do
    request = %{
      content_classification: :secret,
      clearance: :internal,
      quota_used: 1,
      quota_limit: 10
    }

    assert {:ok, result} = AuthorizationModels.content_context_decision(request)
    assert result.decision == :deny
    assert :content_above_clearance in result.reasons
  end

  test "context failures challenge then lock" do
    base = %{content_classification: :internal, clearance: :secret, quota_limit: 10}

    assert {:ok, challenge} =
             AuthorizationModels.content_context_decision(Map.put(base, :failed_attempts, 5))

    assert challenge.decision == :challenge
    assert challenge.human_challenge_required

    assert {:ok, locked} =
             AuthorizationModels.content_context_decision(Map.put(base, :failed_attempts, 10))

    assert locked.decision == :deny
    assert :account_locked in locked.reasons
  end

  test "quota and connection limits deny contextually" do
    request = %{
      content_classification: :public,
      clearance: :public,
      quota_used: 10,
      quota_limit: 10,
      connections_today: 100,
      connection_limit: 100
    }

    assert {:ok, result} = AuthorizationModels.content_context_decision(request)
    assert :quota_exceeded in result.reasons
    assert :connection_limit_reached in result.reasons
    assert result.quota_remaining == 0
  end

  test "human challenge is conditional not always on" do
    assert {:ok, calm} = AuthorizationModels.human_challenge_gate(%{failed_attempts: 1})
    assert calm.decision == :allow
    refute calm.always_on

    assert {:ok, risky} = AuthorizationModels.human_challenge_gate(%{failed_attempts: 6})
    assert risky.decision == :challenge

    assert {:ok, passed} =
             AuthorizationModels.human_challenge_gate(%{
               failed_attempts: 6,
               challenge_passed: true
             })

    assert passed.decision == :allow
  end

  test "constrained interface hides functions without privilege" do
    request = %{
      privileges: [:read_reports],
      items: [
        %{function: :view_report, required_privilege: :read_reports},
        %{function: :delete_user, required_privilege: :admin},
        %{function: :export_keys, required_privilege: :admin}
      ]
    }

    assert {:ok, result} = AuthorizationModels.constrained_interface(request)
    assert result.visible_functions == [:view_report]
    assert result.hidden_count == 2
    assert result.server_enforcement_required
  end

  test "temporal isolation allows inside window only" do
    request = %{hour: 9, window_start_hour: 8, window_end_hour: 17}
    assert {:ok, result} = AuthorizationModels.temporal_isolation(request)
    assert result.decision == :allow
    assert result.isolated

    assert {:ok, outside} =
             AuthorizationModels.temporal_isolation(%{request | hour: 20})

    assert outside.decision == :deny
  end

  test "temporal isolation wraps midnight and blocks maintenance" do
    request = %{hour: 1, window_start_hour: 22, window_end_hour: 2}
    assert {:ok, result} = AuthorizationModels.temporal_isolation(request)
    assert result.decision == :allow

    assert {:ok, maintenance} =
             AuthorizationModels.temporal_isolation(Map.put(request, :maintenance_running, true))

    assert maintenance.reasons == [:maintenance_in_progress]
  end

  test "evaluate dispatches by model" do
    request =
      Map.merge(attributes(), %{model: :attribute_based})

    assert {:ok, result} = AuthorizationModels.evaluate(request)
    assert result.model == :attribute_based
    assert result.decision == :allow
    assert {:error, :invalid_request} = AuthorizationModels.evaluate(%{model: :unknown})
  end

  test "malformed requests are rejected" do
    assert {:error, :invalid_request} = AuthorizationModels.reference_monitor(%{})
    assert {:error, :invalid_request} = AuthorizationModels.matrix_decision(%{entries: "x"})
    assert {:error, :invalid_request} = AuthorizationModels.attribute_decision(%{})
    assert {:error, :invalid_request} = AuthorizationModels.evaluate(:mandatory)
  end
end
