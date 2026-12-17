defmodule AEliteEstrangeira.Illuminati.FederatedIdentity do
  @moduledoc """
  Deterministic federated identity defense.

  One credential for many systems removes the incentive to write
  secrets down, and concentrates the blast radius in the same
  move. Inside one organization that trade is single sign-on;
  across organizations it is federation, where an identity
  provider authenticates and asserts, a service provider or
  relying party trusts and decides, and attributes feed the
  authorization decision without ever replacing authentication.

  Ticket authentication proves both sides: the client shows a
  ticket plus an authenticator under a session key, and the
  service proves it could read that authenticator. The center
  that issues tickets holds every key, so its compromise is
  total and its absence stops new access; redundancy, short
  ticket lifetimes, a tight clock window and replay memory are
  what keep that concentration survivable.

  A federated assertion is a bearer instrument until it is
  bound: one-time use, short life, audience, state and nonce
  binding, encrypted transport and dual-factor protection at
  the provider are the difference between convenience and a
  single key to every relying party. Sessions left idle lock
  first and terminate second, sooner where the data is
  sensitive or the room is public.

  Only metadata enters this module: counts, times, flags and
  hashes. No password, ticket, key, assertion or biometric
  sample is accepted, stored or returned.
  """

  @protocols [:saml, :openid, :ticket, :directory]
  @roles [
    :principal,
    :identity_provider,
    :service_provider,
    :relying_party,
    :assertion_consumer_service,
    :key_distribution_center,
    :ticket_granting_service,
    :directory
  ]
  @trust_scopes [:single_enterprise, :cross_organization]
  @weak_ciphers [:des, :triple_des, :rc4]
  @sensitivities [:low, :medium, :high]
  @max_ticket_lifetime_seconds 36_000
  @clock_tolerance_seconds 300
  @max_assertion_lifetime_seconds 300
  @default_lock_seconds 300
  @default_terminate_seconds 600

  @critical_reasons [
    :weak_cipher,
    :cleartext_sensitive_field,
    :plaintext_directory,
    :plaintext_identifier,
    :replayable_assertion
  ]
  @high_reasons [
    :expired_ticket,
    :authenticator_outside_window,
    :authenticator_replay,
    :missing_mutual_authentication,
    :center_unavailable,
    :missing_dual_factor,
    :missing_encryption,
    :session_past_termination,
    :high_false_accept
  ]
  @medium_reasons [
    :excessive_lifetime,
    :center_single_point_of_failure,
    :assertion_lifetime_excessive,
    :assertion_not_audience_bound,
    :assertion_not_state_bound,
    :assertion_not_nonce_bound,
    :missing_csrf_protection,
    :large_blast_radius,
    :phishing_exposed_provider,
    :credential_sprawl,
    :secrets_written_down,
    :directory_not_redundant,
    :idle_limits_too_long,
    :screen_past_lock,
    :high_false_reject,
    :slow_enrollment,
    :low_throughput,
    :low_acceptability,
    :vendor_lab_figures_only,
    :cost_exceeds_sensitivity
  ]

  def protocols, do: @protocols
  def roles, do: @roles
  def trust_scopes, do: @trust_scopes

  def classify_scope(issuer_org, consumer_org)
      when is_binary(issuer_org) and is_binary(consumer_org) and issuer_org != "" and
             consumer_org != "" do
    if issuer_org == consumer_org do
      %{scope: :single_enterprise, federated: false}
    else
      %{scope: :cross_organization, federated: true}
    end
  end

  def classify_scope(_issuer_org, _consumer_org), do: {:error, :invalid_request}

  def consumer_role(:saml), do: :service_provider
  def consumer_role(:openid), do: :relying_party
  def consumer_role(:ticket), do: :service_provider
  def consumer_role(:directory), do: :service_provider
  def consumer_role(_protocol), do: {:error, :unknown_protocol}

  def delivery_point(:saml), do: :assertion_consumer_service
  def delivery_point(:openid), do: :redirect
  def delivery_point(:ticket), do: :ticket_presentation
  def delivery_point(:directory), do: :directory_bind
  def delivery_point(_protocol), do: {:error, :unknown_protocol}

  def validate_flow(%{} = record) do
    protocol = Map.get(record, :protocol)
    steps = Map.get(record, :steps)

    cond do
      protocol not in @protocols ->
        {:error, :unknown_protocol}

      not is_list(steps) ->
        {:error, :invalid_request}

      true ->
        reasons =
          []
          |> add_unless(:request in steps, :missing_request)
          |> add_unless(:authenticate_at_provider in steps, :missing_provider_authentication)
          |> add_unless(delivery_point(protocol) in steps, :missing_delivery)
          |> add_unless(:grant in steps, :missing_grant)
          |> add_if(
            ordered?(steps, :grant, :authenticate_at_provider) == false and
              :grant in steps and :authenticate_at_provider in steps,
            :grant_before_authentication
          )
          |> add_if(
            ordered?(steps, delivery_point(protocol), :authenticate_at_provider) == false and
              delivery_point(protocol) in steps and :authenticate_at_provider in steps,
            :delivery_before_authentication
          )
          |> add_unless(Map.get(record, :assertion_present) == true, :missing_assertion)

        %{
          protocol: protocol,
          consumer_role: consumer_role(protocol),
          delivery_point: delivery_point(protocol),
          decision: if(reasons == [], do: :accept, else: :reject),
          reasons: reasons,
          authorization_attributes_present:
            Map.get(record, :authorization_attributes_present) == true
        }
    end
  end

  def validate_flow(_record), do: {:error, :invalid_request}

  def privilege_decision(%{} = record) do
    required = Map.get(record, :required_attributes, [])
    granted = Map.get(record, :granted_attributes, [])

    cond do
      not is_list(required) or not is_list(granted) ->
        {:error, :invalid_request}

      Map.get(record, :authenticated) != true ->
        %{decision: :deny, reasons: [:not_authenticated], missing_attributes: required}

      true ->
        missing = Enum.reject(required, &(&1 in granted))

        %{
          decision: if(missing == [], do: :allow, else: :deny),
          reasons: if(missing == [], do: [], else: [:missing_privilege_attribute]),
          missing_attributes: missing
        }
    end
  end

  def privilege_decision(_record), do: {:error, :invalid_request}

  def ticket_assessment(%{} = record) do
    issued_at = Map.get(record, :issued_at)
    expires_at = Map.get(record, :expires_at)
    now = Map.get(record, :now)
    authenticator_at = Map.get(record, :authenticator_at)
    seen = Map.get(record, :seen_authenticator_hashes, [])
    hash = Map.get(record, :authenticator_hash)

    if valid_times?([issued_at, expires_at, now, authenticator_at]) and is_list(seen) do
      lifetime = expires_at - issued_at

      reasons =
        []
        |> add_if(Map.get(record, :cipher) in @weak_ciphers, :weak_cipher)
        |> add_if(now >= expires_at, :expired_ticket)
        |> add_if(lifetime > @max_ticket_lifetime_seconds, :excessive_lifetime)
        |> add_if(
          abs(now - authenticator_at) > @clock_tolerance_seconds,
          :authenticator_outside_window
        )
        |> add_if(is_binary(hash) and hash in seen, :authenticator_replay)
        |> add_unless(
          Map.get(record, :mutual_authentication) == true,
          :missing_mutual_authentication
        )
        |> add_if(
          Map.get(record, :sensitive_fields_cleartext) == true,
          :cleartext_sensitive_field
        )
        |> add_unless(
          Map.get(record, :center_redundant) == true,
          :center_single_point_of_failure
        )
        |> add_if(
          Map.get(record, :center_available) == false and
            Map.get(record, :new_authentication) == true,
          :center_unavailable
        )
        |> add_if(
          Map.get(record, :offline_guessing_exposed) == true,
          :offline_guessing_exposure
        )

      %{
        decision:
          if(reasons -- [:center_single_point_of_failure] == [], do: :accept, else: :reject),
        severity: severity(reasons),
        reasons: reasons,
        lifetime_seconds: lifetime,
        clock_skew_seconds: abs(now - authenticator_at)
      }
    else
      {:error, :invalid_request}
    end
  end

  def ticket_assessment(_record), do: {:error, :invalid_request}

  def mutual_proof(authenticator_at, proof)
      when is_integer(authenticator_at) and is_integer(proof) do
    %{decision: if(proof == authenticator_at + 1, do: :accept, else: :reject)}
  end

  def mutual_proof(_authenticator_at, _proof), do: {:error, :invalid_request}

  def biometric_selection(%{} = record) do
    far = Map.get(record, :false_accept_rate)
    frr = Map.get(record, :false_reject_rate)
    enrollment = Map.get(record, :enrollment_seconds)
    throughput = Map.get(record, :throughput_per_minute)
    acceptability = Map.get(record, :acceptability_score)
    sensitivity = Map.get(record, :sensitivity, :medium)

    cond do
      not valid_rate?(far) or not valid_rate?(frr) ->
        {:error, :invalid_rate}

      sensitivity not in @sensitivities ->
        {:error, :invalid_request}

      not valid_non_negative?(enrollment) or not valid_non_negative?(throughput) ->
        {:error, :invalid_request}

      true ->
        reasons =
          []
          |> add_if(far > 0.001, :high_false_accept)
          |> add_if(frr > 0.05, :high_false_reject)
          |> add_if(enrollment > 120, :slow_enrollment)
          |> add_if(throughput < 10, :low_throughput)
          |> add_if(is_number(acceptability) and acceptability < 0.6, :low_acceptability)
          |> add_if(Map.get(record, :vendor_lab_figures_only) == true, :vendor_lab_figures_only)
          |> add_if(
            sensitivity == :low and Map.get(record, :total_cost_band) == :high,
            :cost_exceeds_sensitivity
          )
          |> add_if(Map.get(record, :contact_wear) == true, :contact_wear_maintenance)

        balance =
          cond do
            far == frr -> :balanced
            far > frr -> :accept_biased
            true -> :reject_biased
          end

        %{
          severity: severity(reasons),
          reasons: reasons,
          error_balance: balance,
          recommendation:
            cond do
              :high_false_accept in reasons -> :reject_modality
              reasons == [] -> :adopt
              true -> :adopt_with_controls
            end
        }
    end
  end

  def biometric_selection(_record), do: {:error, :invalid_request}

  def credential_sprawl(%{} = record) do
    separate = Map.get(record, :separate_credentials)
    systems = Map.get(record, :systems)

    if valid_non_negative?(separate) and valid_non_negative?(systems) do
      reasons =
        []
        |> add_if(separate > 5, :credential_sprawl)
        |> add_if(Map.get(record, :secrets_written_down) == true, :secrets_written_down)
        |> add_if(
          Map.get(record, :conflicting_expiry_rules) == true,
          :conflicting_expiry_rules
        )

      %{
        severity: severity(reasons),
        reasons: reasons,
        separate_credentials: separate,
        systems: systems,
        recommendation: if(reasons == [], do: :keep, else: :centralize_authentication)
      }
    else
      {:error, :invalid_request}
    end
  end

  def credential_sprawl(_record), do: {:error, :invalid_request}

  def directory_assessment(%{} = record) do
    reasons =
      []
      |> add_unless(Map.get(record, :encrypted_transport) == true, :plaintext_directory)
      |> add_unless(Map.get(record, :redundant) == true, :directory_not_redundant)
      |> add_unless(
        Map.get(record, :central_credential_source) == true,
        :no_central_credential_source
      )
      |> add_if(Map.get(record, :available) == false, :directory_unavailable)

    %{
      severity: severity(reasons),
      reasons: reasons,
      new_authentication: if(:directory_unavailable in reasons, do: :deny, else: :allow),
      existing_session: :valid_until_expiry
    }
  end

  def directory_assessment(_record), do: {:error, :invalid_request}

  def idle_policy(%{} = record) do
    idle = Map.get(record, :idle_seconds)
    sensitivity = Map.get(record, :sensitivity, :medium)
    lock_after = Map.get(record, :lock_after_seconds, @default_lock_seconds)
    terminate_after = Map.get(record, :terminate_after_seconds, @default_terminate_seconds)

    cond do
      not valid_non_negative?(idle) ->
        {:error, :invalid_request}

      sensitivity not in @sensitivities ->
        {:error, :invalid_request}

      not valid_non_negative?(lock_after) or not valid_non_negative?(terminate_after) ->
        {:error, :invalid_request}

      terminate_after <= lock_after ->
        {:error, :invalid_request}

      true ->
        limit_lock =
          if sensitivity == :high or Map.get(record, :public_area) == true, do: 300, else: 600

        limit_terminate = if sensitivity == :high, do: 600, else: 1_800

        reasons =
          []
          |> add_if(
            lock_after > limit_lock or terminate_after > limit_terminate,
            :idle_limits_too_long
          )
          |> add_if(idle >= lock_after and idle < terminate_after, :screen_past_lock)
          |> add_if(idle >= terminate_after, :session_past_termination)

        decision =
          cond do
            idle >= terminate_after -> :terminate_session
            idle >= lock_after -> :lock_screen
            true -> :active
          end

        %{
          decision: decision,
          severity: severity(reasons),
          reasons: reasons,
          lock_after_seconds: lock_after,
          terminate_after_seconds: terminate_after
        }
    end
  end

  def idle_policy(_record), do: {:error, :invalid_request}

  def federation_assessment(%{} = record) do
    protocol = Map.get(record, :protocol)
    lifetime = Map.get(record, :assertion_lifetime_seconds)
    linked = Map.get(record, :linked_relying_parties, 0)

    cond do
      protocol not in @protocols ->
        {:error, :unknown_protocol}

      not valid_non_negative?(lifetime) or not valid_non_negative?(linked) ->
        {:error, :invalid_request}

      true ->
        reasons =
          []
          |> add_unless(Map.get(record, :https_endpoints) == true, :plaintext_identifier)
          |> add_unless(Map.get(record, :assertion_one_time) == true, :replayable_assertion)
          |> add_if(lifetime > @max_assertion_lifetime_seconds, :assertion_lifetime_excessive)
          |> add_unless(
            Map.get(record, :audience_bound) == true,
            :assertion_not_audience_bound
          )
          |> add_unless(Map.get(record, :state_bound) == true, :assertion_not_state_bound)
          |> add_unless(Map.get(record, :nonce_bound) == true, :assertion_not_nonce_bound)
          |> add_unless(Map.get(record, :csrf_protection) == true, :missing_csrf_protection)
          |> add_unless(Map.get(record, :dual_factor) == true, :missing_dual_factor)
          |> add_unless(
            Map.get(record, :encryption_in_transit) == true and
              Map.get(record, :encryption_at_rest) == true,
            :missing_encryption
          )
          |> add_if(linked > 20, :large_blast_radius)
          |> add_unless(
            Map.get(record, :phishing_resistant) == true,
            :phishing_exposed_provider
          )

        %{
          protocol: protocol,
          severity: severity(reasons),
          reasons: reasons,
          linked_relying_parties: linked,
          compromise_response:
            if(linked > 0,
              do: [:revoke_at_provider, :sweep_relying_party_sessions],
              else: [:revoke_at_provider]
            )
        }
    end
  end

  def federation_assessment(_record), do: {:error, :invalid_request}

  def evaluate(%{} = record) do
    sections = [
      ticket: &ticket_assessment/1,
      biometric: &biometric_selection/1,
      sprawl: &credential_sprawl/1,
      directory: &directory_assessment/1,
      idle: &idle_policy/1,
      federation: &federation_assessment/1
    ]

    results =
      for {key, fun} <- sections,
          is_map(Map.get(record, key)),
          into: %{} do
        {key, fun.(Map.get(record, key))}
      end

    if results == %{} do
      {:error, :invalid_request}
    else
      reasons =
        results
        |> Map.values()
        |> Enum.flat_map(fn
          %{reasons: reasons} -> reasons
          _other -> []
        end)
        |> Enum.uniq()

      %{
        severity: severity(reasons),
        reasons: reasons,
        sections: Map.keys(results),
        results: results
      }
    end
  end

  def evaluate(_record), do: {:error, :invalid_request}

  defp ordered?(steps, later, earlier) do
    Enum.find_index(steps, &(&1 == earlier)) < Enum.find_index(steps, &(&1 == later))
  end

  defp valid_times?(times), do: Enum.all?(times, &is_integer/1)
  defp valid_rate?(rate), do: is_number(rate) and rate >= 0 and rate <= 1
  defp valid_non_negative?(value), do: is_number(value) and value >= 0

  defp severity([]), do: :none

  defp severity(reasons) do
    cond do
      Enum.any?(reasons, &(&1 in @critical_reasons)) -> :critical
      Enum.any?(reasons, &(&1 in @high_reasons)) -> :high
      Enum.any?(reasons, &(&1 in @medium_reasons)) -> :medium
      true -> :low
    end
  end

  defp add_if(reasons, true, reason), do: reasons ++ [reason]
  defp add_if(reasons, false, _reason), do: reasons
  defp add_unless(reasons, true, _reason), do: reasons
  defp add_unless(reasons, false, reason), do: reasons ++ [reason]
end
