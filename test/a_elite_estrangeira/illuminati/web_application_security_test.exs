defmodule AEliteEstrangeira.Illuminati.WebApplicationSecurityTest do
  use ExUnit.Case, async: true

  alias AEliteEstrangeira.Illuminati.WebApplicationSecurity

  defp client(overrides \\ %{}) do
    Map.merge(
      %{
        kind: :client_code,
        trust: :sandboxed,
        sensitive_logic_server_side: true,
        client_code_inventoried: true,
        sandbox_segregated: true,
        actions_monitored: true,
        file_access_denied: true,
        network_origin_only: true,
        spawn_denied: true,
        native_loading_denied: true,
        native_calls_denied: true,
        integrity_verified: true,
        signature_valid: true,
        signature_checked_before_run: true,
        default_deny_unsigned: true,
        policy_central: true,
        prompt_not_boundary: true,
        patch_channel_verified: true
      },
      overrides
    )
  end

  defp frame(overrides \\ %{}) do
    Map.merge(
      %{
        kind: :frame_protection,
        framing_refused: true,
        overlay_detected: true,
        confirmation_names_action: true,
        confirmation_unhideable: true,
        sensitive_action_reconfirmed: true
      },
      overrides
    )
  end

  defp cookie(overrides \\ %{}) do
    Map.merge(
      %{
        kind: :cookie_session,
        cookie_type: :session,
        session_id_bits: 128,
        session_random: true,
        server_state_decides: true,
        alteration_assumed: true,
        secure_transport_only: true,
        script_access_denied: true,
        sso_not_cookie_only: true
      },
      overrides
    )
  end

  defp script(overrides \\ %{}) do
    Map.merge(
      %{
        kind: :script_injection,
        input_validated: true,
        output_encoded: true,
        context_encoding: true,
        reflected_covered: true,
        stored_covered: true,
        third_party_covered: true,
        same_origin_enforced: true,
        cookie_theft_blocked: true
      },
      overrides
    )
  end

  defp input(overrides \\ %{}) do
    Map.merge(
      %{
        kind: :input_validation,
        validation: :allowlist,
        allowlist_defined: true,
        type_checked: true,
        length_bounded: true,
        range_checked: true,
        encoding_accounted: true,
        punctuation_handled: true
      },
      overrides
    )
  end

  defp query(overrides \\ %{}) do
    Map.merge(
      %{
        kind: :query_injection,
        parameterized: true,
        input_bound_as_value: true,
        stacked_statements_blocked: true,
        least_privilege_account: true,
        errors_opaque: true,
        read_write_separated: true,
        input_validated: true
      },
      overrides
    )
  end

  defp review(overrides \\ %{}) do
    Map.merge(
      %{
        kind: :web_review,
        risk_checklist_current: true,
        review_gate: true,
        controls_separated: true,
        proxy_tested: true,
        vulnerable_target_tested: true,
        complexity_reduced: true,
        surface_minimized: true
      },
      overrides
    )
  end

  defp one(record) do
    {:ok, %{records: [evaluated]}} = WebApplicationSecurity.evaluate(%{records: [record]})
    evaluated
  end

  test "complete records of every kind are allowed" do
    records = [client(), frame(), cookie(), script(), input(), query(), review()]

    assert {:ok, %{summary: summary}} =
             WebApplicationSecurity.evaluate(%{records: records})

    assert summary == %{
             total: 7,
             allowed: 7,
             held: 0,
             denied: 0,
             sandboxed: 7,
             allowlisted: 7
           }
  end

  test "sensitive logic on the client is denied" do
    assert %{decision: :deny, reasons: [:sensitive_logic_on_client]} =
             one(client(%{sensitive_logic_server_side: false}))
  end

  test "unsigned client code is denied" do
    assert %{decision: :deny, reasons: reasons} = one(client(%{trust: :unsigned}))
    assert :unsigned_client_code in reasons
  end

  test "signed code without a sandbox is denied" do
    assert %{decision: :deny, reasons: [:signed_without_sandbox]} =
             one(client(%{trust: :signed, sandbox_segregated: false}))
  end

  test "signed code inside a sandbox is allowed" do
    assert %{decision: :allow} = one(client(%{trust: :signed}))
  end

  test "sandbox escape capabilities are denied" do
    for field <- [
          :file_access_denied,
          :spawn_denied,
          :native_loading_denied,
          :native_calls_denied
        ] do
      assert %{decision: :deny} = one(client(%{field => false}))
    end
  end

  test "unverified integrity and unproven trust are denied" do
    assert %{decision: :deny} = one(client(%{integrity_verified: false}))
    assert %{decision: :deny, reasons: reasons} = one(client(%{signature_valid: false}))
    assert :trust_unproven in reasons
  end

  test "trusted location alone proves trust" do
    assert %{decision: :allow} =
             one(client(%{signature_valid: false, trusted_location: true}))
  end

  test "prompt as boundary and unsigned allowance are denied" do
    assert %{decision: :deny} = one(client(%{prompt_not_boundary: false}))
    assert %{decision: :deny} = one(client(%{default_deny_unsigned: false}))
  end

  test "unbounded network and unmonitored actions hold" do
    assert %{decision: :hold, reasons: [:network_unbounded]} =
             one(client(%{network_origin_only: false}))

    assert %{decision: :hold, reasons: [:actions_unmonitored]} =
             one(client(%{actions_monitored: false}))
  end

  test "framing a sensitive page is denied" do
    assert %{decision: :deny, reasons: [:framing_allowed]} =
             one(frame(%{framing_refused: false}))
  end

  test "hideable confirmation is denied and unnamed confirmation holds" do
    assert %{decision: :deny} = one(frame(%{confirmation_unhideable: false}))

    assert %{decision: :hold, reasons: [:confirmation_unnamed]} =
             one(frame(%{confirmation_names_action: false}))
  end

  test "short or predictable session identifiers are denied" do
    assert %{decision: :deny, reasons: [:session_id_short]} =
             one(cookie(%{session_id_bits: 64}))

    assert %{decision: :deny, reasons: [:session_not_random]} =
             one(cookie(%{session_random: false}))
  end

  test "plaintext and script readable cookies are denied" do
    assert %{decision: :deny} = one(cookie(%{secure_transport_only: false}))
    assert %{decision: :deny} = one(cookie(%{script_access_denied: false}))
  end

  test "client state and cookie only sign on are denied" do
    assert %{decision: :deny} = one(cookie(%{server_state_decides: false}))
    assert %{decision: :deny} = one(cookie(%{sso_not_cookie_only: false}))
  end

  test "persistent cookies need justification and bounds" do
    assert %{decision: :hold, reasons: reasons} = one(cookie(%{cookie_type: :persistent}))
    assert :persistent_unjustified in reasons
    assert :persistent_unbounded in reasons

    assert %{decision: :allow} =
             one(
               cookie(%{
                 cookie_type: :persistent,
                 persistent_justified: true,
                 persistent_bounded: true
               })
             )
  end

  test "unvalidated input and unencoded output are denied" do
    assert %{decision: :deny} = one(script(%{input_validated: false}))
    assert %{decision: :deny} = one(script(%{output_encoded: false}))
    assert %{decision: :deny} = one(script(%{cookie_theft_blocked: false}))
  end

  test "uncovered injection paths hold" do
    for field <- [:reflected_covered, :stored_covered, :third_party_covered] do
      assert %{decision: :hold} = one(script(%{field => false}))
    end
  end

  test "absent validation and denylist only are denied" do
    assert %{decision: :deny, reasons: reasons} = one(input(%{validation: :none}))
    assert :validation_absent in reasons
    assert %{decision: :deny, reasons: reasons} = one(input(%{validation: :denylist}))
    assert :denylist_only in reasons
  end

  test "undefined allowlist and unchecked shape hold" do
    assert %{decision: :hold, reasons: [:allowlist_undefined]} =
             one(input(%{allowlist_defined: false}))

    assert %{decision: :hold} = one(input(%{length_bounded: false}))
    assert %{decision: :hold} = one(input(%{encoding_accounted: false}))
  end

  test "unparameterized and interpolated queries are denied" do
    assert %{decision: :deny} = one(query(%{parameterized: false}))
    assert %{decision: :deny} = one(query(%{input_bound_as_value: false}))
    assert %{decision: :deny} = one(query(%{stacked_statements_blocked: false}))
    assert %{decision: :deny} = one(query(%{input_validated: false}))
  end

  test "overprivileged account and revealing errors hold" do
    assert %{decision: :hold, reasons: [:account_overprivileged]} =
             one(query(%{least_privilege_account: false}))

    assert %{decision: :hold, reasons: [:errors_revealing]} =
             one(query(%{errors_opaque: false}))
  end

  test "stale checklist and untested review hold" do
    assert %{decision: :hold, reasons: [:checklist_stale]} =
             one(review(%{risk_checklist_current: false}))

    assert %{decision: :hold} = one(review(%{proxy_tested: false}))
    assert %{decision: :hold} = one(review(%{complexity_reduced: false}))
  end

  test "score drops with each reason" do
    assert %{score: 90} = one(review(%{surface_minimized: false}))
    assert %{score: 80} = one(review(%{surface_minimized: false, complexity_reduced: false}))
  end

  test "invalid requests are rejected" do
    assert {:error, :invalid_request} = WebApplicationSecurity.evaluate(%{})
    assert {:error, :invalid_request} = WebApplicationSecurity.evaluate(%{records: []})
    assert {:error, :invalid_request} = WebApplicationSecurity.evaluate(nil)

    assert {:error, :invalid_request} =
             WebApplicationSecurity.evaluate(%{records: [%{kind: :unknown}]})

    assert {:error, :invalid_request} =
             WebApplicationSecurity.evaluate(%{records: [client(%{trust: :root})]})

    assert {:error, :invalid_request} =
             WebApplicationSecurity.evaluate(%{records: [cookie(%{session_id_bits: -1})]})

    assert {:error, :invalid_request} =
             WebApplicationSecurity.evaluate(%{records: List.duplicate(review(), 65)})
  end
end
