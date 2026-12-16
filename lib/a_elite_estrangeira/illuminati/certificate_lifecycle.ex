defmodule AEliteEstrangeira.Illuminati.CertificateLifecycle do
  @moduledoc """
  Deterministic certificate lifecycle and key management decision.

  Trust is transitive through a hierarchy: a trusted root
  authority creates intermediate authorities, which create
  issuing authorities, and a client that trusts the root
  trusts certificates signed down that chain. The root key
  therefore stays offline and heavily protected, path
  validation must reach a trusted root, and an untrusted
  or self signed chain proves nothing on its own.

  Certificates live through registration, creation,
  certification, storage, use, renewal, revocation and
  expiry. Registration binds an identity to a public key
  before issuance, the issued certificate carries subject,
  issuer, public key, validity period, serial and the
  authority signature, and extensions state the permitted
  uses. Expired, revoked, misbound or wrong purpose
  certificates fail closed.

  Private keys are stored by risk. Software stores suit
  lower risk individual keys and remain exposed to memory
  and cold boot style attacks; hardware stores protect
  high value and authority keys. Key management covers
  generation, distribution, storage, entry, use, recovery,
  destruction and archiving, protects against modification
  and unauthorized disclosure, and depends on training so
  holders do not share authentication material.

  Recovery and escrow trade availability against trust.
  A stored copy of a private key prevents total loss when
  the holder loses it, and escrow lets a trusted third
  party decrypt under exceptional circumstances, but both
  concentrate risk: split custody, separation of duties,
  defined circumstances and audit are required, and a
  signing key is never escrowed because recovery would
  destroy non repudiation.

  Revocation must be checked before trust. A revocation
  list names revoked serials, commonly after private key
  compromise, but the whole list downloads on each update,
  it is not real time, and blocked access leaves stale
  state. An online status protocol answers one serial in
  near real time with lower bandwidth and storage, so it
  is preferred; unchecked or stale revocation denies.

  Decentralized trust signs keys directly between people
  with no central authority, combining symmetric and
  asymmetric encryption, hashing and signatures for
  messages and files. Trust there is personal and graded
  by introducer signatures, never automatic, and an
  unsigned or untrusted key is held, not trusted.

  Transport encryption protects sensitive data on hostile
  and private networks alike. The handshake negotiates
  parameters, the server presents its certificate, the
  client validates chain, validity, name and revocation,
  a session key is established, both sides confirm with
  finished messages, and only then encrypted application
  data flows. Legacy protocol versions, weak ciphers,
  skipped validation or data before finished deny.
  """

  @kinds [
    :trust_hierarchy,
    :certificate_lifecycle,
    :key_storage,
    :key_management,
    :key_recovery,
    :revocation_check,
    :decentralized_trust,
    :transport_encryption
  ]
  @storage [:software, :hardware, :offline]
  @revocation [:list, :online_status, :none]
  @protocol [:tls_1_3, :tls_1_2, :tls_1_1, :tls_1_0, :ssl_3_0]
  @boolean_fields [
    :root_trusted,
    :root_offline,
    :chain_validated,
    :identity_registered,
    :certificate_signed,
    :validity_current,
    :purpose_matches,
    :serial_present,
    :extensions_checked,
    :high_value_key,
    :authority_key,
    :generation_protected,
    :distribution_protected,
    :use_audited,
    :destruction_defined,
    :holder_trained,
    :split_custody,
    :separation_of_duties,
    :circumstances_defined,
    :signing_key,
    :revocation_checked,
    :status_fresh,
    :access_blocked,
    :introducer_signed,
    :personally_verified,
    :sensitive_data,
    :certificate_validated,
    :name_matches,
    :session_key_established,
    :finished_confirmed,
    :strong_cipher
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
           preferred: Enum.count(evaluated, &(&1.status == :preferred)),
           legacy: Enum.count(evaluated, &(&1.status == :legacy))
         }
       }}
    else
      _ -> {:error, :invalid_request}
    end
  end

  def evaluate(_request), do: {:error, :invalid_request}

  @spec lifecycle_stages() :: [atom()]
  def lifecycle_stages do
    [:registration, :creation, :certification, :storage, :use, :renewal, :revocation, :expiry]
  end

  defp valid_record?(%{} = record) do
    Map.get(record, :kind) in @kinds and
      Map.get(record, :storage, :hardware) in @storage and
      Map.get(record, :revocation, :online_status) in @revocation and
      Map.get(record, :protocol, :tls_1_3) in @protocol and
      Enum.all?(@boolean_fields, fn field -> is_boolean(Map.get(record, field, false)) end)
  end

  defp valid_record?(_record), do: false
  defp flag(record, field), do: Map.get(record, field, false)

  defp evaluate_record(record) do
    reasons =
      []
      |> hierarchy_reasons(record)
      |> lifecycle_reasons(record)
      |> storage_reasons(record)
      |> management_reasons(record)
      |> recovery_reasons(record)
      |> revocation_reasons(record)
      |> decentralized_reasons(record)
      |> transport_reasons(record)

    %{
      kind: record.kind,
      status: status(record),
      decision: decide(reasons),
      reasons: reasons,
      score: max(0, 100 - 10 * length(reasons))
    }
  end

  defp status(%{kind: :revocation_check, revocation: :online_status}), do: :preferred
  defp status(%{kind: :transport_encryption, protocol: :tls_1_3}), do: :preferred
  defp status(%{kind: :revocation_check, revocation: :list}), do: :legacy

  defp status(%{kind: :transport_encryption, protocol: protocol})
       when protocol in [:tls_1_1, :tls_1_0, :ssl_3_0],
       do: :legacy

  defp status(_record), do: :standard

  defp hierarchy_reasons(reasons, %{kind: :trust_hierarchy} = record) do
    reasons
    |> add_unless(flag(record, :root_trusted), :root_untrusted)
    |> add_unless(flag(record, :root_offline), :root_key_online)
    |> add_unless(flag(record, :chain_validated), :chain_unvalidated)
  end

  defp hierarchy_reasons(reasons, _record), do: reasons

  defp lifecycle_reasons(reasons, %{kind: :certificate_lifecycle} = record) do
    reasons
    |> add_unless(flag(record, :identity_registered), :identity_unregistered)
    |> add_unless(flag(record, :certificate_signed), :certificate_unsigned)
    |> add_unless(flag(record, :validity_current), :certificate_not_current)
    |> add_unless(flag(record, :purpose_matches), :purpose_mismatch)
    |> add_unless(flag(record, :serial_present), :serial_absent)
    |> add_unless(flag(record, :extensions_checked), :extensions_unchecked)
    |> add_unless(flag(record, :revocation_checked), :revocation_unchecked)
  end

  defp lifecycle_reasons(reasons, _record), do: reasons

  defp storage_reasons(reasons, %{kind: :key_storage} = record) do
    storage = Map.get(record, :storage, :hardware)

    reasons
    |> add_if(
      storage == :software and (flag(record, :high_value_key) or flag(record, :authority_key)),
      :high_value_key_in_software
    )
    |> add_if(storage == :software and flag(record, :sensitive_data), :software_store_sensitive)
  end

  defp storage_reasons(reasons, _record), do: reasons

  defp management_reasons(reasons, %{kind: :key_management} = record) do
    reasons
    |> add_unless(flag(record, :generation_protected), :generation_unprotected)
    |> add_unless(flag(record, :distribution_protected), :distribution_unprotected)
    |> add_unless(flag(record, :use_audited), :use_unaudited)
    |> add_unless(flag(record, :destruction_defined), :destruction_undefined)
    |> add_unless(flag(record, :holder_trained), :holder_untrained)
  end

  defp management_reasons(reasons, _record), do: reasons

  defp recovery_reasons(reasons, %{kind: :key_recovery} = record) do
    reasons
    |> add_if(flag(record, :signing_key), :signing_key_escrowed)
    |> add_unless(flag(record, :split_custody), :custody_unsplit)
    |> add_unless(flag(record, :separation_of_duties), :duties_unseparated)
    |> add_unless(flag(record, :circumstances_defined), :circumstances_undefined)
    |> add_unless(flag(record, :use_audited), :recovery_unaudited)
  end

  defp recovery_reasons(reasons, _record), do: reasons

  defp revocation_reasons(reasons, %{kind: :revocation_check} = record) do
    method = Map.get(record, :revocation, :online_status)

    reasons
    |> add_if(method == :none, :revocation_unchecked)
    |> add_unless(flag(record, :revocation_checked), :revocation_unchecked)
    |> add_unless(flag(record, :status_fresh), :revocation_status_stale)
    |> add_if(flag(record, :access_blocked), :revocation_access_blocked)
    |> add_if(method == :list, :revocation_list_legacy)
  end

  defp revocation_reasons(reasons, _record), do: reasons

  defp decentralized_reasons(reasons, %{kind: :decentralized_trust} = record) do
    reasons
    |> add_unless(flag(record, :introducer_signed), :key_unsigned_by_introducer)
    |> add_unless(flag(record, :personally_verified), :key_not_personally_verified)
  end

  defp decentralized_reasons(reasons, _record), do: reasons

  defp transport_reasons(reasons, %{kind: :transport_encryption} = record) do
    protocol = Map.get(record, :protocol, :tls_1_3)

    reasons
    |> add_if(protocol in [:tls_1_1, :tls_1_0, :ssl_3_0], :legacy_protocol)
    |> add_unless(flag(record, :certificate_validated), :certificate_unvalidated)
    |> add_unless(flag(record, :name_matches), :name_mismatch)
    |> add_unless(flag(record, :revocation_checked), :revocation_unchecked)
    |> add_unless(flag(record, :session_key_established), :session_key_absent)
    |> add_unless(flag(record, :finished_confirmed), :finished_unconfirmed)
    |> add_unless(flag(record, :strong_cipher), :cipher_weak)
  end

  defp transport_reasons(reasons, _record), do: reasons

  @deny_reasons [
    :root_untrusted,
    :chain_unvalidated,
    :identity_unregistered,
    :certificate_unsigned,
    :certificate_not_current,
    :purpose_mismatch,
    :revocation_unchecked,
    :high_value_key_in_software,
    :generation_unprotected,
    :distribution_unprotected,
    :signing_key_escrowed,
    :custody_unsplit,
    :revocation_status_stale,
    :revocation_access_blocked,
    :legacy_protocol,
    :certificate_unvalidated,
    :name_mismatch,
    :session_key_absent,
    :finished_unconfirmed,
    :cipher_weak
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
