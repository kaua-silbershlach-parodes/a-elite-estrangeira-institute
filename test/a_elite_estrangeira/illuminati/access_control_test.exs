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
end
