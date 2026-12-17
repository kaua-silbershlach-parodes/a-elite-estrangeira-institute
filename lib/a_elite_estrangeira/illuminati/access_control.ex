defmodule AEliteEstrangeira.Illuminati.AccessControl do
  @moduledoc """
  Deterministic access decision with least privilege and separation
  of duties.

  Identification alone grants nothing: authentication factor
  categories prove the claim, authorization scopes bound what may
  be done, requested scopes beyond the minimum necessary are
  denied, and a critical action needs a second person to approve.
  The audit record carries hashes only, never raw identifiers.

  Network admission authenticates at the port before any network
  address is granted: a supplicant presents credentials through an
  authenticator, an authentication server decides, and posture
  checks on patch, antivirus and firewall state either admit the
  endpoint or quarantine it on an isolated segment where only
  remediation services are reachable. Extensible authentication
  methods are ranked by mutual authentication, protected tunnel
  and certificate proof; one-way and flawed methods never admit.

  Accounts live through administration, maintenance, monitoring
  and revocation. Identity is verified before access is issued,
  reviewed when duties change, monitored with success and failure
  logging matched to resource value, and revoked with its
  sessions when no longer required. A shared or generic identity
  negates accountability, so identity must be unique,
  non-descriptive, unshared and tracked.
  """

  @factor_categories [:know, :have, :are, :somewhere]
  @objectives %{
    confidentiality: :disclosure,
    integrity: :alteration,
    availability: :destruction
  }
  @max_scopes 64
  @actions [:read, :write, :execute]
  @posture_checks [:patches_current, :antivirus_current, :firewall_enabled]
  @lifecycle_stages [:administration, :maintenance, :monitoring, :revocation]
  @iam_roadmap [
    :identification_and_authentication,
    :biometrics_and_single_sign_on,
    :federated_and_cloud_identity,
    :authorization_mechanisms
  ]
  @eap_methods [:leap, :eap_md5, :eap_fast, :peap, :eap_ttls, :eap_tls]
  @eap_profiles %{
    leap: %{
      mutual_authentication: true,
      client_certificate_required: false,
      server_certificate_required: false,
      protected_tunnel: false,
      credential: :password,
      strength: 1,
      verdict: :do_not_use,
      deployment_complexity: :low,
      risks: [:significant_flaws, :password_cracking]
    },
    eap_md5: %{
      mutual_authentication: false,
      client_certificate_required: false,
      server_certificate_required: false,
      protected_tunnel: false,
      credential: :password,
      strength: 2,
      verdict: :weak,
      deployment_complexity: :low,
      risks: [:one_way_authentication, :man_in_the_middle, :password_cracking]
    },
    eap_fast: %{
      mutual_authentication: true,
      client_certificate_required: false,
      server_certificate_required: false,
      protected_tunnel: true,
      credential: :protected_access_credential,
      strength: 3,
      verdict: :acceptable,
      deployment_complexity: :medium,
      risks: [:pre_shared_credential_protection]
    },
    peap: %{
      mutual_authentication: true,
      client_certificate_required: false,
      server_certificate_required: true,
      protected_tunnel: true,
      credential: :inner_password,
      strength: 4,
      verdict: :preferred,
      deployment_complexity: :medium,
      risks: [:server_certificate_validation]
    },
    eap_ttls: %{
      mutual_authentication: true,
      client_certificate_required: false,
      server_certificate_required: true,
      protected_tunnel: true,
      credential: :inner_password,
      strength: 5,
      verdict: :preferred,
      deployment_complexity: :medium,
      risks: [:server_certificate_validation]
    },
    eap_tls: %{
      mutual_authentication: true,
      client_certificate_required: true,
      server_certificate_required: true,
      protected_tunnel: true,
      credential: :certificate,
      strength: 6,
      verdict: :preferred,
      deployment_complexity: :high,
      risks: [:certificate_lifecycle_cost]
    }
  }
  @factor_profiles %{
    know: %{
      examples: [:password, :passphrase, :pin],
      strengths: [:simplest_to_implement, :widely_supported, :inexpensive],
      weaknesses: [:forgotten, :written_down, :guessed, :shared],
      cost: :low,
      loss_risk: :high,
      privacy_risk: :low,
      reader_required: false,
      enrollment_required: false,
      standalone_sufficient: true,
      combination_required: false
    },
    have: %{
      examples: [:token, :smart_card, :smartphone, :key],
      strengths: [:rotating_proof, :difficult_to_guess],
      weaknesses: [:lost, :stolen, :replacement_cost, :reader_cost],
      cost: :medium,
      loss_risk: :medium,
      privacy_risk: :low,
      reader_required: true,
      enrollment_required: true,
      standalone_sufficient: true,
      combination_required: false
    },
    are: %{
      examples: [:fingerprint, :face, :iris, :retina],
      strengths: [:hard_to_lose, :nothing_to_carry, :unique_to_individual],
      weaknesses: [:privacy, :enrollment, :trait_change, :spoofing, :reader_cost],
      cost: :high,
      loss_risk: :low,
      privacy_risk: :high,
      reader_required: true,
      enrollment_required: true,
      standalone_sufficient: true,
      combination_required: false
    },
    somewhere: %{
      examples: [:gps, :ip_geolocation, :physical_console, :known_number],
      strengths: [:context_signal, :deny_outside_boundary],
      weaknesses: [:spoofed_location, :coarse_ip_location],
      cost: :low,
      loss_risk: :low,
      privacy_risk: :medium,
      reader_required: false,
      enrollment_required: false,
      standalone_sufficient: false,
      combination_required: true
    }
  }

  @spec factor_categories() :: [atom()]
  def factor_categories, do: @factor_categories

  @spec actions() :: [atom()]
  def actions, do: @actions

  @spec posture_checks() :: [atom()]
  def posture_checks, do: @posture_checks

  @spec lifecycle_stages() :: [atom()]
  def lifecycle_stages, do: @lifecycle_stages

  @spec iam_roadmap() :: [atom()]
  def iam_roadmap, do: @iam_roadmap

  @spec eap_methods() :: [atom()]
  def eap_methods, do: @eap_methods

  @spec eap_method_profile(atom()) :: {:ok, map()} | {:error, :unknown_eap_method}
  def eap_method_profile(method) when method in @eap_methods do
    {:ok, Map.put(@eap_profiles[method], :method, method)}
  end

  def eap_method_profile(_method), do: {:error, :unknown_eap_method}

  @spec eap_method_acceptable?(atom(), atom()) :: boolean()
  def eap_method_acceptable?(method, sensitivity \\ :standard)

  def eap_method_acceptable?(method, :standard) when method in @eap_methods do
    @eap_profiles[method].verdict in [:acceptable, :preferred]
  end

  def eap_method_acceptable?(method, :sensitive) when method in @eap_methods do
    profile = @eap_profiles[method]

    profile.mutual_authentication and profile.protected_tunnel and
      profile.strength >= 4
  end

  def eap_method_acceptable?(_method, _sensitivity), do: false

  @spec port_admission(map()) :: {:ok, map()} | {:error, :invalid_request}
  def port_admission(%{} = record) do
    method = Map.get(record, :eap_method)

    if valid_port_record?(record, method) do
      roles = %{
        supplicant: flag(record, :supplicant_present),
        authenticator: flag(record, :authenticator_present),
        authentication_server: flag(record, :authentication_server_present)
      }

      failed_posture =
        Enum.reject(@posture_checks, &flag(record, &1))

      reasons =
        []
        |> add_reason(not roles.supplicant, :supplicant_missing)
        |> add_reason(not roles.authenticator, :authenticator_missing)
        |> add_reason(not roles.authentication_server, :authentication_server_missing)
        |> add_reason(is_nil(method), :eap_method_missing)
        |> add_reason(
          not is_nil(method) and not eap_method_acceptable?(method),
          :eap_method_too_weak
        )
        |> add_reason(not flag(record, :authenticated), :unauthenticated)

      decision =
        cond do
          reasons != [] -> :deny
          failed_posture != [] -> :quarantine
          true -> :grant
        end

      {:ok,
       %{
         decision: decision,
         reasons: reasons,
         roles: roles,
         authenticator_role: :pass_through,
         authentication_server_decides: true,
         eap_method: method,
         failed_posture_checks: failed_posture,
         segment: segment(decision),
         layer3_access: decision == :grant,
         allowed_traffic: allowed_traffic(decision, record),
         remediation_services:
           if(decision == :quarantine and flag(record, :remediation_available),
             do: [:patches, :antivirus_updates],
             else: []
           )
       }}
    else
      {:error, :invalid_request}
    end
  end

  def port_admission(_record), do: {:error, :invalid_request}

  @spec provisioning_lifecycle(map()) :: {:ok, map()} | {:error, :invalid_request}
  def provisioning_lifecycle(%{} = account) do
    resource_value = Map.get(account, :resource_value, :sensitive)

    if resource_value in [:public, :sensitive] and valid_flags?(account) do
      sensitive = resource_value == :sensitive

      reasons =
        []
        |> add_reason(not flag(account, :identity_verified), :identity_not_verified)
        |> add_reason(not flag(account, :need_confirmed), :account_not_required)
        |> add_reason(not flag(account, :review_current), :maintenance_review_overdue)
        |> add_reason(
          not flag(account, :inconsistencies_checked),
          :account_data_unchecked
        )
        |> add_reason(
          sensitive and not flag(account, :log_success),
          :successful_access_unlogged
        )
        |> add_reason(
          sensitive and not flag(account, :log_failure),
          :failed_access_unlogged
        )
        |> add_reason(
          flag(account, :revocation_required) and not flag(account, :access_revoked),
          :revocation_pending
        )
        |> add_reason(
          flag(account, :revocation_required) and not flag(account, :sessions_revoked),
          :sessions_not_revoked
        )

      state =
        cond do
          flag(account, :revocation_required) and flag(account, :access_revoked) and
              flag(account, :sessions_revoked) ->
            :revoked

          reasons == [] ->
            :active

          true ->
            :attention_required
        end

      {:ok,
       %{
         state: state,
         stages: @lifecycle_stages,
         reasons: reasons,
         resource_value: resource_value,
         success_logging_required: sensitive,
         failure_logging_required: sensitive,
         review_on_transfer_or_duty_change: true,
         teach_not_to_share_privilege: true
       }}
    else
      {:error, :invalid_request}
    end
  end

  def provisioning_lifecycle(_account), do: {:error, :invalid_request}

  @spec identity_quality(map()) :: {:ok, map()} | {:error, :invalid_request}
  def identity_quality(%{} = identity) do
    if valid_flags?(identity) do
      reasons =
        []
        |> add_reason(not flag(identity, :unique), :identity_not_unique)
        |> add_reason(flag(identity, :descriptive), :identity_descriptive)
        |> add_reason(flag(identity, :shared), :identity_shared)
        |> add_reason(flag(identity, :generic), :identity_generic)
        |> add_reason(not flag(identity, :tracked), :identity_untracked)
        |> add_reason(
          not flag(identity, :naming_standard),
          :naming_standard_missing
        )

      accountability =
        flag(identity, :unique) and not flag(identity, :shared) and
          not flag(identity, :generic) and flag(identity, :tracked)

      {:ok,
       %{
         verdict: if(reasons == [], do: :sound, else: :weak),
         reasons: reasons,
         accountability_possible: accountability,
         identification_is_proof: false
       }}
    else
      {:error, :invalid_request}
    end
  end

  def identity_quality(_identity), do: {:error, :invalid_request}

  @spec aaa_chain(map()) :: {:ok, map()} | {:error, :invalid_request}
  def aaa_chain(%{} = record) do
    if valid_flags?(record) do
      identified = flag(record, :identified)
      authenticated = flag(record, :authenticated)
      authorized = flag(record, :authorized)
      logged = flag(record, :accountability_logged)
      shared = flag(record, :shared_account)

      reasons =
        []
        |> add_reason(not identified, :missing_identification)
        |> add_reason(identified and not authenticated, :missing_authentication)
        |> add_reason(authorized and not authenticated, :authorization_before_authentication)
        |> add_reason(authenticated and not authorized, :missing_authorization)
        |> add_reason(not logged, :accountability_unlogged)
        |> add_reason(shared, :shared_account_negates_accountability)

      {:ok,
       %{
         decision: if(reasons == [], do: :allow, else: :deny),
         reasons: reasons,
         stages: %{
           identification: identified,
           authentication: authenticated,
           authorization: authorized,
           accountability: logged and not shared
         }
       }}
    else
      {:error, :invalid_request}
    end
  end

  def aaa_chain(_record), do: {:error, :invalid_request}

  @spec factor_profile(atom()) :: {:ok, map()} | {:error, :unknown_factor_category}
  def factor_profile(category) when category in @factor_categories do
    {:ok, Map.put(@factor_profiles[category], :category, category)}
  end

  def factor_profile(_category), do: {:error, :unknown_factor_category}

  @spec factor_combination([atom()], atom()) ::
          {:ok, map()} | {:error, :invalid_request}
  def factor_combination(categories, sensitivity \\ :standard)

  def factor_combination(categories, sensitivity)
      when is_list(categories) and sensitivity in [:standard, :sensitive] do
    if Enum.all?(categories, &(&1 in @factor_categories)) do
      distinct = categories |> Enum.uniq() |> Enum.sort()
      count = length(distinct)

      reasons =
        []
        |> add_reason(distinct == [], :missing_authentication)
        |> add_reason(distinct == [:somewhere], :location_alone_insufficient)
        |> add_reason(
          sensitivity == :sensitive and count < 2,
          :multi_factor_required
        )
        |> add_reason(
          sensitivity == :sensitive and distinct == [:know],
          :knowledge_alone_too_weak
        )

      assurance =
        cond do
          count == 0 -> :none
          count == 1 -> :single
          true -> :multi
        end

      {:ok,
       %{
         decision: if(reasons == [], do: :allow, else: :deny),
         reasons: reasons,
         categories: distinct,
         distinct_categories: count,
         multi_factor: count >= 2,
         assurance: assurance,
         sensitivity: sensitivity,
         balance: [:cost, :accuracy, :user_acceptance]
       }}
    else
      {:error, :invalid_request}
    end
  end

  def factor_combination(_categories, _sensitivity), do: {:error, :invalid_request}

  @spec authorize_action(map()) :: {:ok, map()} | {:error, :invalid_request}
  def authorize_action(%{} = request) do
    granted = Map.get(request, :granted_actions, [])
    required = Map.get(request, :required_actions, [])
    requested = Map.get(request, :requested_action)

    if action_list?(granted) and action_list?(required) and requested in @actions do
      reasons =
        []
        |> add_reason(requested not in granted, :action_not_granted)
        |> add_reason(requested not in required, :excess_privilege)

      {:ok,
       %{
         decision: if(reasons == [], do: :allow, else: :deny),
         reasons: reasons,
         requested_action: requested,
         granted_actions: Enum.sort(Enum.uniq(granted)),
         required_actions: Enum.sort(Enum.uniq(required)),
         deny_by_default: true,
         least_privilege: true
       }}
    else
      {:error, :invalid_request}
    end
  end

  def authorize_action(_request), do: {:error, :invalid_request}

  @spec evaluate(map()) :: {:ok, map()} | {:error, :invalid_request}
  def evaluate(%{} = request) do
    subject = Map.get(request, :subject_id)
    approver = Map.get(request, :approver_id)
    factors = Map.get(request, :factor_categories, [])
    granted = Map.get(request, :granted_scopes, [])
    requested = Map.get(request, :requested_scopes, [])
    required = Map.get(request, :required_scopes, requested)
    critical = Map.get(request, :critical, false)
    objective = Map.get(request, :objective, :confidentiality)

    if valid_shape?(factors, granted, requested, required, critical, objective) do
      categories = factors |> Enum.uniq() |> Enum.sort()
      excess = Enum.sort(requested -- required)
      ungranted = Enum.sort(requested -- granted)

      reasons =
        []
        |> add_reason(not present?(subject), :missing_identification)
        |> add_reason(categories == [], :missing_authentication)
        |> add_reason(critical and length(categories) < 2, :multi_factor_required)
        |> add_reason(ungranted != [], :scope_not_granted)
        |> add_reason(excess != [], :excess_privilege)
        |> add_reason(critical and not present?(approver), :second_approver_required)
        |> add_reason(
          critical and present?(subject) and approver == subject,
          :separation_of_duties
        )

      {:ok,
       %{
         decision: if(reasons == [], do: :allow, else: :deny),
         reasons: reasons,
         objective: objective,
         opposing_threat: Map.fetch!(@objectives, objective),
         factor_categories: categories,
         multi_factor: length(categories) >= 2,
         requested_scopes: Enum.sort(Enum.uniq(requested)),
         excess_scopes: excess,
         ungranted_scopes: ungranted,
         critical: critical,
         audit: %{
           subject_hash: hash_id(subject),
           approver_hash: hash_id(approver),
           accountability: :hash_only
         }
       }}
    else
      {:error, :invalid_request}
    end
  end

  def evaluate(_request), do: {:error, :invalid_request}

  defp segment(:grant), do: :production
  defp segment(:quarantine), do: :isolated_vlan
  defp segment(:deny), do: :unauthenticated

  defp allowed_traffic(:grant, _record), do: [:authenticated_traffic]
  defp allowed_traffic(:quarantine, _record), do: [:remediation_only]
  defp allowed_traffic(:deny, _record), do: [:eapol_only]

  defp valid_port_record?(record, method) do
    (is_nil(method) or method in @eap_methods) and valid_flags?(record)
  end

  defp valid_flags?(record) do
    Enum.all?(record, fn
      {key, value} when key in [:resource_value, :eap_method] -> is_atom(value)
      {_key, value} -> is_boolean(value)
    end)
  end

  defp flag(record, key), do: Map.get(record, key, false) == true

  defp action_list?(actions) do
    is_list(actions) and Enum.all?(actions, &(&1 in @actions))
  end

  defp valid_shape?(factors, granted, requested, required, critical, objective) do
    is_list(factors) and Enum.all?(factors, &(&1 in @factor_categories)) and
      scope_list?(granted) and scope_list?(requested) and scope_list?(required) and
      is_boolean(critical) and Map.has_key?(@objectives, objective)
  end

  defp scope_list?(scopes) do
    is_list(scopes) and length(scopes) <= @max_scopes and
      Enum.all?(scopes, &is_atom/1)
  end

  defp present?(value), do: is_binary(value) and String.trim(value) != ""

  defp add_reason(reasons, true, reason), do: reasons ++ [reason]
  defp add_reason(reasons, false, _reason), do: reasons

  defp hash_id(value) when is_binary(value) do
    :crypto.hash(:sha256, value)
    |> Base.encode16(case: :lower)
    |> binary_part(0, 32)
  end

  defp hash_id(_value), do: nil
end
