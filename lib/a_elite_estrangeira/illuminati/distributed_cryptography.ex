defmodule AEliteEstrangeira.Illuminati.DistributedCryptography do
  @moduledoc """
  Deterministic distributed data, distributed system and
  cryptography foundation decision.

  Data topology is a security decision. Centralized data
  lives in one place under central backup, restore and
  administration, which gives uniformity and consistency,
  but a distant central authority cannot always know
  whether a remote requester is a valid member with a
  real need. Decentralized data lets remote offices
  maintain and access data locally or centrally, and
  distributed data lets any office reach data locally,
  through other offices, or centrally. Local registration
  authority near the requester, with on site approval by
  a manager who knows the person, closes the identity
  gap that central issuance alone cannot close.

  A distributed environment shares information between
  multi location applications through a network, which
  makes system and security management complex. An agent
  performs a task on behalf of a subject in another
  environment, while a proxy also performs the task but
  hides the identity of the subject requesting it, and
  the two are never confused. Strong integrity controls
  prevent concurrent processes from corrupting data,
  configuration is managed across every system,
  connections are established and maintained securely,
  abuse through the network connections is detected and
  prevented, transferred data is protected, and backup
  and recovery cover every site, because one failure can
  affect many sites and users at the same time.

  A distributed system is portable across platforms with
  little effort, interoperable through a unified manner
  of connection regardless of platform, transparent so
  implementation detail stays hidden from the user,
  extensible, robust and secure, accommodates standards
  so data stays reusable in open formats instead of
  proprietary formats that cannot be exported, and meets
  the functional requirements of the user. Security and
  usability are balanced: access follows need to know,
  and policy violators are never allowed through.

  Distributed processing enhances local control, keeps
  data readily available, supports a decentralized
  structure, raises productivity through local entry with
  online editing and error correction, lets each user
  control and schedule local work, hides physical
  distance, responds to local conditions, minimizes the
  effect of downtime with alternate processing locations,
  lowers hardware and telecommunication cost, and raises
  telecommunication capacity. The same spread raises
  total cost across locations, multiplies network entry
  points and nodes, invites outsider break in and virus
  invasion, makes security administration harder, risks
  data compatibility problems, and can leave design and
  operation without proper professional involvement.
  Secure links help only when the remote host is first
  proven uncompromised and unable to act as a gateway
  into the central infrastructure, every entry point is
  maintained at all times, small sites have competent
  administration, and data synchronization across sites
  is controlled.

  Cryptology studies secure communication through both
  cryptography, rendering messages indecipherable except
  to intended recipients, and cryptanalysis, breaking
  and analyzing ciphers. A cryptosystem is a protocol
  built from fundamental techniques. Plaintext is the
  original message, ciphertext is the encrypted form,
  encryption creates ciphertext from plaintext,
  decryption restores plaintext, and the work factor is
  the effort required to break the ciphertext rather
  than decrypt it with the key. Deployment is judged by
  correct use, because common mistakes defeat strong
  algorithms.

  Entropy is randomness per bit. A truly random coin
  flip carries one bit, eight truly random flips carry
  eight bits, and a key ideally carries entropy equal
  to its length, so a 128 bit key provides 128 bits of
  entropy. Entropy below the key length means the key
  space is smaller than the key suggests, and strong
  cryptography maximizes entropy.

  Encryption garbles the message so meaning is concealed
  through exclusive or, substitution arbitrary or by
  rotation, permutation, and hybrid combinations of
  them, first in single key systems. Exclusive or
  outputs one when exactly one input is one and zero
  when inputs match, combining a key with plaintext to
  create ciphertext and restoring plaintext when the
  same key is combined again. Confusion destroys
  patterns connecting key to ciphertext and substitution
  provides it, while diffusion destroys patterns
  connecting plaintext to ciphertext and permutation
  provides it, so strong ciphertext appears random with
  no order for analysis to follow.

  Rotation substitution shifts every character by a set
  number of places and arbitrary substitution replaces
  one letter with another; both are one to one, easy to
  break, and mono alphabetic forms fall to frequency
  analysis because common letters stay common. A
  polyalphabetic cipher uses multiple substitution
  alphabets so the same plaintext letter does not always
  become the same ciphertext letter, countering frequency
  analysis. Permutation rearranges order and provides
  diffusion, and modern ciphers combine substitution
  with permutation. Classical single technique ciphers
  are never trusted with sensitive data.

  A one time pad needs two identical pads kept secure,
  a truly random key at least as long as the plaintext,
  ciphertext of the same length, and each key used once
  and never reused. Only when randomness, single use
  and pad security all hold is the result unbreakable,
  and large data volumes make those constraints hard or
  impossible to satisfy.

  Cryptography is planned, never installed and
  forgotten. The lifecycle covers limitations, algorithm
  selection, protocol governance and key management,
  taken as one holistic approach before deployment.
  Counts stay integers.
  """

  @kinds [
    :data_topology,
    :distributed_environment,
    :distributed_requirements,
    :distributed_processing,
    :cryptosystem,
    :entropy,
    :cipher_technique,
    :one_time_pad,
    :cryptography_lifecycle
  ]
  @topology [:centralized, :decentralized, :distributed]
  @technique [:xor, :rotation, :arbitrary_substitution, :polyalphabetic, :permutation, :hybrid]
  @boolean_fields [
    :central_backup,
    :central_administration,
    :uniformity,
    :local_registration,
    :onsite_approval,
    :need_verified,
    :local_access,
    :central_access,
    :peer_access,
    :integrity_controls,
    :configuration_managed,
    :secure_connections,
    :abuse_prevented,
    :transfer_protected,
    :backup_recovery,
    :agent_identity_known,
    :proxy_hides_identity,
    :portable,
    :interoperable,
    :transparent,
    :extensible,
    :robust_secure,
    :standards_accommodated,
    :open_format,
    :functional_requirements_met,
    :need_to_know,
    :local_control,
    :data_available,
    :local_entry,
    :online_editing,
    :local_scheduling,
    :alternate_processing,
    :entry_points_maintained,
    :secure_links,
    :remote_host_verified,
    :gateway_blocked,
    :competent_administration,
    :data_compatible,
    :professional_involvement,
    :synchronization_controlled,
    :intended_recipient_only,
    :cryptanalysis_reviewed,
    :work_factor_assessed,
    :deployment_reviewed,
    :truly_random,
    :confusion,
    :diffusion,
    :sensitive_data,
    :frequency_resistant,
    :pads_secure,
    :key_reused,
    :limitations_known,
    :algorithm_selected,
    :protocol_governed,
    :key_managed,
    :lifecycle_planned
  ]
  @max_records 64
  @min_entropy_bits 128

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
           distributed: Enum.count(evaluated, &(&1.topology == :distributed)),
           sensitive: Enum.count(evaluated, & &1.sensitive)
         }
       }}
    else
      _ -> {:error, :invalid_request}
    end
  end

  def evaluate(_request), do: {:error, :invalid_request}

  defp valid_record?(%{} = record) do
    Map.get(record, :kind) in @kinds and
      Map.get(record, :topology, :centralized) in @topology and
      Map.get(record, :technique, :hybrid) in @technique and
      level?(Map.get(record, :entropy_bits, 0), 4096) and
      level?(Map.get(record, :key_bits, 0), 4096) and
      level?(Map.get(record, :plaintext_bytes, 0), 1_000_000_000) and
      level?(Map.get(record, :key_bytes, 0), 1_000_000_000) and
      level?(Map.get(record, :entry_points, 0), 100_000) and
      Enum.all?(@boolean_fields, fn field -> is_boolean(Map.get(record, field, false)) end)
  end

  defp valid_record?(_record), do: false
  defp level?(value, max), do: is_integer(value) and value >= 0 and value <= max
  defp flag(record, field), do: Map.get(record, field, false)

  defp evaluate_record(record) do
    reasons =
      []
      |> topology_reasons(record)
      |> environment_reasons(record)
      |> requirements_reasons(record)
      |> processing_reasons(record)
      |> cryptosystem_reasons(record)
      |> entropy_reasons(record)
      |> technique_reasons(record)
      |> pad_reasons(record)
      |> lifecycle_reasons(record)

    %{
      kind: record.kind,
      topology: Map.get(record, :topology, :centralized),
      technique: Map.get(record, :technique, :hybrid),
      sensitive: flag(record, :sensitive_data),
      decision: decide(reasons),
      reasons: reasons,
      score: max(0, 100 - 10 * length(reasons))
    }
  end

  defp topology_reasons(reasons, %{kind: :data_topology} = record) do
    topology = Map.get(record, :topology, :centralized)

    reasons
    |> add_unless(flag(record, :central_backup), :central_backup_absent)
    |> add_unless(flag(record, :central_administration), :central_administration_absent)
    |> add_if(
      topology == :centralized and not flag(record, :local_registration),
      :local_registration_absent
    )
    |> add_if(
      topology == :centralized and not flag(record, :onsite_approval),
      :onsite_approval_absent
    )
    |> add_unless(flag(record, :need_verified), :need_unverified)
    |> add_if(
      topology in [:decentralized, :distributed] and not flag(record, :local_access),
      :local_access_absent
    )
    |> add_if(topology == :distributed and not flag(record, :peer_access), :peer_access_absent)
    |> add_unless(flag(record, :uniformity), :uniformity_absent)
  end

  defp topology_reasons(reasons, _record), do: reasons

  defp environment_reasons(reasons, %{kind: :distributed_environment} = record) do
    reasons
    |> add_unless(flag(record, :integrity_controls), :integrity_controls_absent)
    |> add_unless(flag(record, :configuration_managed), :configuration_unmanaged)
    |> add_unless(flag(record, :secure_connections), :connections_insecure)
    |> add_unless(flag(record, :abuse_prevented), :network_abuse_unprevented)
    |> add_unless(flag(record, :transfer_protected), :transfer_unprotected)
    |> add_unless(flag(record, :backup_recovery), :backup_recovery_absent)
    |> add_if(
      flag(record, :proxy_hides_identity) and not flag(record, :agent_identity_known),
      :agent_proxy_confused
    )
  end

  defp environment_reasons(reasons, _record), do: reasons

  defp requirements_reasons(reasons, %{kind: :distributed_requirements} = record) do
    reasons
    |> add_unless(flag(record, :portable), :portability_absent)
    |> add_unless(flag(record, :interoperable), :interoperability_absent)
    |> add_unless(flag(record, :transparent), :transparency_absent)
    |> add_unless(flag(record, :extensible), :extensibility_absent)
    |> add_unless(flag(record, :robust_secure), :robustness_security_absent)
    |> add_unless(flag(record, :standards_accommodated), :standards_unaccommodated)
    |> add_unless(flag(record, :open_format), :proprietary_format_locked)
    |> add_unless(flag(record, :functional_requirements_met), :functional_requirements_unmet)
    |> add_unless(flag(record, :need_to_know), :need_to_know_absent)
  end

  defp requirements_reasons(reasons, _record), do: reasons

  defp processing_reasons(reasons, %{kind: :distributed_processing} = record) do
    reasons
    |> add_unless(flag(record, :local_control), :local_control_absent)
    |> add_unless(flag(record, :data_available), :data_unavailable)
    |> add_unless(flag(record, :local_entry), :local_entry_absent)
    |> add_unless(flag(record, :online_editing), :online_editing_absent)
    |> add_unless(flag(record, :local_scheduling), :local_scheduling_absent)
    |> add_unless(flag(record, :alternate_processing), :alternate_processing_absent)
    |> add_unless(flag(record, :entry_points_maintained), :entry_points_unmaintained)
    |> add_unless(flag(record, :secure_links), :secure_links_absent)
    |> add_unless(flag(record, :remote_host_verified), :remote_host_unverified)
    |> add_unless(flag(record, :gateway_blocked), :gateway_open)
    |> add_unless(flag(record, :competent_administration), :administration_incompetent)
    |> add_unless(flag(record, :data_compatible), :data_incompatible)
    |> add_unless(flag(record, :professional_involvement), :professional_involvement_absent)
    |> add_unless(flag(record, :synchronization_controlled), :synchronization_uncontrolled)
  end

  defp processing_reasons(reasons, _record), do: reasons

  defp cryptosystem_reasons(reasons, %{kind: :cryptosystem} = record) do
    reasons
    |> add_unless(flag(record, :intended_recipient_only), :recipient_unbounded)
    |> add_unless(flag(record, :cryptanalysis_reviewed), :cryptanalysis_unreviewed)
    |> add_unless(flag(record, :work_factor_assessed), :work_factor_unassessed)
    |> add_unless(flag(record, :deployment_reviewed), :deployment_unreviewed)
    |> add_unless(flag(record, :confusion), :confusion_absent)
    |> add_unless(flag(record, :diffusion), :diffusion_absent)
  end

  defp cryptosystem_reasons(reasons, _record), do: reasons

  defp entropy_reasons(reasons, %{kind: :entropy} = record) do
    entropy = Map.get(record, :entropy_bits, 0)
    key_bits = Map.get(record, :key_bits, 0)

    reasons
    |> add_unless(flag(record, :truly_random), :randomness_unproven)
    |> add_if(entropy < @min_entropy_bits, :entropy_below_minimum)
    |> add_if(key_bits > 0 and entropy < key_bits, :entropy_below_key_length)
  end

  defp entropy_reasons(reasons, _record), do: reasons

  defp technique_reasons(reasons, %{kind: :cipher_technique} = record) do
    technique = Map.get(record, :technique, :hybrid)
    classical = technique in [:rotation, :arbitrary_substitution, :permutation]

    reasons
    |> add_if(classical and flag(record, :sensitive_data), :classical_cipher_on_sensitive_data)
    |> add_if(
      technique in [:rotation, :arbitrary_substitution] and
        not flag(record, :frequency_resistant),
      :frequency_analysis_exposed
    )
    |> add_if(technique == :xor and not flag(record, :truly_random), :xor_key_not_random)
    |> add_if(technique == :hybrid and not flag(record, :confusion), :hybrid_confusion_absent)
    |> add_if(technique == :hybrid and not flag(record, :diffusion), :hybrid_diffusion_absent)
  end

  defp technique_reasons(reasons, _record), do: reasons

  defp pad_reasons(reasons, %{kind: :one_time_pad} = record) do
    plaintext = Map.get(record, :plaintext_bytes, 0)
    key = Map.get(record, :key_bytes, 0)

    reasons
    |> add_unless(flag(record, :truly_random), :pad_key_not_random)
    |> add_if(key < plaintext, :pad_key_shorter_than_plaintext)
    |> add_if(flag(record, :key_reused), :pad_key_reused)
    |> add_unless(flag(record, :pads_secure), :pads_unsecured)
  end

  defp pad_reasons(reasons, _record), do: reasons

  defp lifecycle_reasons(reasons, %{kind: :cryptography_lifecycle} = record) do
    reasons
    |> add_unless(flag(record, :lifecycle_planned), :lifecycle_unplanned)
    |> add_unless(flag(record, :limitations_known), :limitations_unknown)
    |> add_unless(flag(record, :algorithm_selected), :algorithm_unselected)
    |> add_unless(flag(record, :protocol_governed), :protocol_ungoverned)
    |> add_unless(flag(record, :key_managed), :key_unmanaged)
  end

  defp lifecycle_reasons(reasons, _record), do: reasons

  @deny_reasons [
    :need_unverified,
    :integrity_controls_absent,
    :connections_insecure,
    :transfer_unprotected,
    :need_to_know_absent,
    :entry_points_unmaintained,
    :remote_host_unverified,
    :gateway_open,
    :synchronization_uncontrolled,
    :recipient_unbounded,
    :entropy_below_minimum,
    :entropy_below_key_length,
    :classical_cipher_on_sensitive_data,
    :frequency_analysis_exposed,
    :pad_key_not_random,
    :pad_key_shorter_than_plaintext,
    :pad_key_reused,
    :pads_unsecured,
    :key_unmanaged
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
