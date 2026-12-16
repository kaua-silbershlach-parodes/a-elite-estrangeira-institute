defmodule AEliteEstrangeira.Illuminati.WebApplicationSecurity do
  @moduledoc """
  Deterministic client code, frame, cookie session, script
  injection, input validation, query injection and web
  review decision.

  Code delivered to a client and executed there is attack
  surface. Sensitive logic stays on the server. Untrusted
  client code runs segregated in a sandbox with monitored
  actions: no local file access, network only back to the
  originating host, no spawned programs, no native library
  loading and no native call definition. Integrity of each
  loaded object is verified before execution. Trusted
  status comes only from a controlled trusted location or
  a valid signature from a trusted identity, and signing
  alone is not containment: signed code outside a sandbox
  runs with full client privilege. Unsigned or untrusted
  components are denied by default, policy is enforced
  centrally, and user prompts are never the boundary.

  Sensitive pages refuse framing, so a transparent overlay
  cannot redress the interface and turn a visible click
  into a different executed action, disabling protection
  or approving a harmful change. Confirmation names the
  real action and cannot be hidden by an overlay.

  Cookies hold session state and are treated as credential
  equivalent. Session identifiers carry at least 128 bits
  of randomness, session cookies die with the browser,
  persistent cookies are bounded and justified, and both
  are assumed alterable by their holder, so server side
  state decides. Secure cookies travel only over encrypted
  transport, script access to session cookies is denied,
  and single sign on is never built on cookie state alone.

  Script injection reflects attacker script through a
  trusted site into the victim browser, riding the same
  origin boundary of protocol, host and port to reach
  cookies and actions the attacker origin could never
  reach directly. Defense is input validation plus output
  encoding in every context, so data stays data and never
  becomes code, reflected or stored, first party or third
  party bounced.

  Input validation accepts known good: an allowlist of
  characters, types, lengths and ranges, rejecting the
  rest. A denylist of rejected characters misses key
  characters and encodings and is never sufficient alone.
  Legitimate punctuation in names is handled by encoding
  and parameterization, not by weakening validation.

  Queries are parameterized, so user input is bound as a
  value and can never close a quote, comment out the tail
  or stack a second statement against the data tier.
  The application account holds least privilege, errors
  reveal no query structure, and read and write paths are
  separated. Web review keeps a current critical risk
  checklist in code review gates, separates controls for
  all applications from web only controls, tests with an
  intercepting proxy against a deliberately vulnerable
  target, and treats complexity itself as risk to reduce.
  Counts stay integers.
  """

  @kinds [
    :client_code,
    :frame_protection,
    :cookie_session,
    :script_injection,
    :input_validation,
    :query_injection,
    :web_review
  ]
  @trust [:sandboxed, :signed, :unsigned]
  @validation [:allowlist, :denylist, :none]
  @cookie_types [:session, :persistent]
  @boolean_fields [
    :sensitive_logic_server_side,
    :client_code_inventoried,
    :sandbox_segregated,
    :actions_monitored,
    :file_access_denied,
    :network_origin_only,
    :spawn_denied,
    :native_loading_denied,
    :native_calls_denied,
    :integrity_verified,
    :trusted_location,
    :signature_valid,
    :signature_checked_before_run,
    :default_deny_unsigned,
    :policy_central,
    :prompt_not_boundary,
    :patch_channel_verified,
    :framing_refused,
    :overlay_detected,
    :confirmation_names_action,
    :confirmation_unhideable,
    :sensitive_action_reconfirmed,
    :session_random,
    :server_state_decides,
    :alteration_assumed,
    :secure_transport_only,
    :script_access_denied,
    :sso_not_cookie_only,
    :persistent_justified,
    :persistent_bounded,
    :input_validated,
    :output_encoded,
    :context_encoding,
    :reflected_covered,
    :stored_covered,
    :third_party_covered,
    :same_origin_enforced,
    :cookie_theft_blocked,
    :allowlist_defined,
    :type_checked,
    :length_bounded,
    :range_checked,
    :encoding_accounted,
    :punctuation_handled,
    :parameterized,
    :input_bound_as_value,
    :stacked_statements_blocked,
    :least_privilege_account,
    :errors_opaque,
    :read_write_separated,
    :risk_checklist_current,
    :review_gate,
    :controls_separated,
    :proxy_tested,
    :vulnerable_target_tested,
    :complexity_reduced,
    :surface_minimized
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
           sandboxed: Enum.count(evaluated, &(&1.trust == :sandboxed)),
           allowlisted: Enum.count(evaluated, &(&1.validation == :allowlist))
         }
       }}
    else
      _ -> {:error, :invalid_request}
    end
  end

  def evaluate(_request), do: {:error, :invalid_request}

  defp valid_record?(%{} = record) do
    Map.get(record, :kind) in @kinds and
      Map.get(record, :trust, :sandboxed) in @trust and
      Map.get(record, :validation, :allowlist) in @validation and
      Map.get(record, :cookie_type, :session) in @cookie_types and
      level?(Map.get(record, :session_id_bits, 128), 512) and
      Enum.all?(@boolean_fields, fn field -> is_boolean(Map.get(record, field, false)) end)
  end

  defp valid_record?(_record), do: false
  defp level?(value, max), do: is_integer(value) and value >= 0 and value <= max
  defp flag(record, field), do: Map.get(record, field, false)

  defp evaluate_record(record) do
    reasons =
      []
      |> client_reasons(record)
      |> frame_reasons(record)
      |> cookie_reasons(record)
      |> script_reasons(record)
      |> input_reasons(record)
      |> query_reasons(record)
      |> review_reasons(record)

    %{
      kind: record.kind,
      trust: Map.get(record, :trust, :sandboxed),
      validation: Map.get(record, :validation, :allowlist),
      decision: decide(reasons),
      reasons: reasons,
      score: max(0, 100 - 10 * length(reasons))
    }
  end

  defp client_reasons(reasons, %{kind: :client_code} = record) do
    trust = Map.get(record, :trust, :sandboxed)

    reasons
    |> add_unless(flag(record, :sensitive_logic_server_side), :sensitive_logic_on_client)
    |> add_unless(flag(record, :client_code_inventoried), :client_code_uninventoried)
    |> add_if(trust == :unsigned, :unsigned_client_code)
    |> add_if(
      trust == :signed and not flag(record, :sandbox_segregated),
      :signed_without_sandbox
    )
    |> add_if(
      trust == :sandboxed and not flag(record, :sandbox_segregated),
      :sandbox_not_segregated
    )
    |> add_unless(flag(record, :actions_monitored), :actions_unmonitored)
    |> add_unless(flag(record, :file_access_denied), :file_access_allowed)
    |> add_unless(flag(record, :network_origin_only), :network_unbounded)
    |> add_unless(flag(record, :spawn_denied), :spawn_allowed)
    |> add_unless(flag(record, :native_loading_denied), :native_loading_allowed)
    |> add_unless(flag(record, :native_calls_denied), :native_calls_allowed)
    |> add_unless(flag(record, :integrity_verified), :integrity_unverified)
    |> add_if(
      not flag(record, :trusted_location) and not flag(record, :signature_valid),
      :trust_unproven
    )
    |> add_unless(flag(record, :signature_checked_before_run), :signature_unchecked)
    |> add_unless(flag(record, :default_deny_unsigned), :unsigned_not_denied)
    |> add_unless(flag(record, :policy_central), :policy_not_central)
    |> add_unless(flag(record, :prompt_not_boundary), :prompt_as_boundary)
    |> add_unless(flag(record, :patch_channel_verified), :patch_channel_unverified)
  end

  defp client_reasons(reasons, _record), do: reasons

  defp frame_reasons(reasons, %{kind: :frame_protection} = record) do
    reasons
    |> add_unless(flag(record, :framing_refused), :framing_allowed)
    |> add_unless(flag(record, :overlay_detected), :overlay_undetected)
    |> add_unless(flag(record, :confirmation_names_action), :confirmation_unnamed)
    |> add_unless(flag(record, :confirmation_unhideable), :confirmation_hideable)
    |> add_unless(flag(record, :sensitive_action_reconfirmed), :action_not_reconfirmed)
  end

  defp frame_reasons(reasons, _record), do: reasons

  defp cookie_reasons(reasons, %{kind: :cookie_session} = record) do
    persistent = Map.get(record, :cookie_type, :session) == :persistent

    reasons
    |> add_if(Map.get(record, :session_id_bits, 128) < 128, :session_id_short)
    |> add_unless(flag(record, :session_random), :session_not_random)
    |> add_unless(flag(record, :server_state_decides), :client_state_trusted)
    |> add_unless(flag(record, :alteration_assumed), :alteration_unassumed)
    |> add_unless(flag(record, :secure_transport_only), :cookie_plaintext)
    |> add_unless(flag(record, :script_access_denied), :cookie_script_readable)
    |> add_unless(flag(record, :sso_not_cookie_only), :sso_cookie_only)
    |> add_if(persistent and not flag(record, :persistent_justified), :persistent_unjustified)
    |> add_if(persistent and not flag(record, :persistent_bounded), :persistent_unbounded)
  end

  defp cookie_reasons(reasons, _record), do: reasons

  defp script_reasons(reasons, %{kind: :script_injection} = record) do
    reasons
    |> add_unless(flag(record, :input_validated), :input_unvalidated)
    |> add_unless(flag(record, :output_encoded), :output_unencoded)
    |> add_unless(flag(record, :context_encoding), :encoding_context_blind)
    |> add_unless(flag(record, :reflected_covered), :reflected_uncovered)
    |> add_unless(flag(record, :stored_covered), :stored_uncovered)
    |> add_unless(flag(record, :third_party_covered), :third_party_uncovered)
    |> add_unless(flag(record, :same_origin_enforced), :same_origin_unenforced)
    |> add_unless(flag(record, :cookie_theft_blocked), :cookie_theft_open)
  end

  defp script_reasons(reasons, _record), do: reasons

  defp input_reasons(reasons, %{kind: :input_validation} = record) do
    validation = Map.get(record, :validation, :allowlist)

    reasons
    |> add_if(validation == :none, :validation_absent)
    |> add_if(validation == :denylist, :denylist_only)
    |> add_if(
      validation == :allowlist and not flag(record, :allowlist_defined),
      :allowlist_undefined
    )
    |> add_unless(flag(record, :type_checked), :type_unchecked)
    |> add_unless(flag(record, :length_bounded), :length_unbounded)
    |> add_unless(flag(record, :range_checked), :range_unchecked)
    |> add_unless(flag(record, :encoding_accounted), :encoding_unaccounted)
    |> add_unless(flag(record, :punctuation_handled), :punctuation_mishandled)
  end

  defp input_reasons(reasons, _record), do: reasons

  defp query_reasons(reasons, %{kind: :query_injection} = record) do
    reasons
    |> add_unless(flag(record, :parameterized), :query_unparameterized)
    |> add_unless(flag(record, :input_bound_as_value), :input_interpolated)
    |> add_unless(flag(record, :stacked_statements_blocked), :stacked_statements_open)
    |> add_unless(flag(record, :least_privilege_account), :account_overprivileged)
    |> add_unless(flag(record, :errors_opaque), :errors_revealing)
    |> add_unless(flag(record, :read_write_separated), :read_write_mixed)
    |> add_unless(flag(record, :input_validated), :query_input_unvalidated)
  end

  defp query_reasons(reasons, _record), do: reasons

  defp review_reasons(reasons, %{kind: :web_review} = record) do
    reasons
    |> add_unless(flag(record, :risk_checklist_current), :checklist_stale)
    |> add_unless(flag(record, :review_gate), :review_not_gated)
    |> add_unless(flag(record, :controls_separated), :controls_mixed)
    |> add_unless(flag(record, :proxy_tested), :proxy_untested)
    |> add_unless(flag(record, :vulnerable_target_tested), :target_untested)
    |> add_unless(flag(record, :complexity_reduced), :complexity_unreduced)
    |> add_unless(flag(record, :surface_minimized), :surface_unminimized)
  end

  defp review_reasons(reasons, _record), do: reasons

  @deny_reasons [
    :sensitive_logic_on_client,
    :unsigned_client_code,
    :signed_without_sandbox,
    :sandbox_not_segregated,
    :file_access_allowed,
    :spawn_allowed,
    :native_loading_allowed,
    :native_calls_allowed,
    :integrity_unverified,
    :trust_unproven,
    :unsigned_not_denied,
    :prompt_as_boundary,
    :framing_allowed,
    :confirmation_hideable,
    :session_id_short,
    :session_not_random,
    :client_state_trusted,
    :cookie_plaintext,
    :cookie_script_readable,
    :sso_cookie_only,
    :input_unvalidated,
    :output_unencoded,
    :cookie_theft_open,
    :validation_absent,
    :denylist_only,
    :query_unparameterized,
    :input_interpolated,
    :stacked_statements_open,
    :query_input_unvalidated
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
