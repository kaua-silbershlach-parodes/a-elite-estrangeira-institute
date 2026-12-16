defmodule AEliteEstrangeira.Illuminati.DistributedCryptographyTest do
  use ExUnit.Case, async: true

  alias AEliteEstrangeira.Illuminati.DistributedCryptography

  defp topology(overrides \\ %{}) do
    Map.merge(
      %{
        kind: :data_topology,
        topology: :distributed,
        central_backup: true,
        central_administration: true,
        need_verified: true,
        local_access: true,
        peer_access: true,
        uniformity: true
      },
      overrides
    )
  end

  defp environment(overrides \\ %{}) do
    Map.merge(
      %{
        kind: :distributed_environment,
        integrity_controls: true,
        configuration_managed: true,
        secure_connections: true,
        abuse_prevented: true,
        transfer_protected: true,
        backup_recovery: true,
        agent_identity_known: true
      },
      overrides
    )
  end

  defp requirements(overrides \\ %{}) do
    Map.merge(
      %{
        kind: :distributed_requirements,
        portable: true,
        interoperable: true,
        transparent: true,
        extensible: true,
        robust_secure: true,
        standards_accommodated: true,
        open_format: true,
        functional_requirements_met: true,
        need_to_know: true
      },
      overrides
    )
  end

  defp processing(overrides \\ %{}) do
    Map.merge(
      %{
        kind: :distributed_processing,
        local_control: true,
        data_available: true,
        local_entry: true,
        online_editing: true,
        local_scheduling: true,
        alternate_processing: true,
        entry_points_maintained: true,
        secure_links: true,
        remote_host_verified: true,
        gateway_blocked: true,
        competent_administration: true,
        data_compatible: true,
        professional_involvement: true,
        synchronization_controlled: true
      },
      overrides
    )
  end

  defp cryptosystem(overrides \\ %{}) do
    Map.merge(
      %{
        kind: :cryptosystem,
        intended_recipient_only: true,
        cryptanalysis_reviewed: true,
        work_factor_assessed: true,
        deployment_reviewed: true,
        confusion: true,
        diffusion: true
      },
      overrides
    )
  end

  defp entropy(overrides \\ %{}) do
    Map.merge(
      %{kind: :entropy, truly_random: true, entropy_bits: 128, key_bits: 128},
      overrides
    )
  end

  defp technique(overrides \\ %{}) do
    Map.merge(
      %{
        kind: :cipher_technique,
        technique: :hybrid,
        sensitive_data: true,
        confusion: true,
        diffusion: true,
        truly_random: true,
        frequency_resistant: true
      },
      overrides
    )
  end

  defp pad(overrides \\ %{}) do
    Map.merge(
      %{
        kind: :one_time_pad,
        truly_random: true,
        plaintext_bytes: 1000,
        key_bytes: 1000,
        key_reused: false,
        pads_secure: true
      },
      overrides
    )
  end

  defp lifecycle(overrides \\ %{}) do
    Map.merge(
      %{
        kind: :cryptography_lifecycle,
        lifecycle_planned: true,
        limitations_known: true,
        algorithm_selected: true,
        protocol_governed: true,
        key_managed: true
      },
      overrides
    )
  end

  defp decide(record) do
    {:ok, %{records: [evaluated]}} = DistributedCryptography.evaluate(%{records: [record]})
    evaluated
  end

  test "allows distributed topology with local and peer access" do
    assert %{decision: :allow, reasons: [], score: 100} = decide(topology())
  end

  test "holds centralized topology without local registration" do
    evaluated = decide(topology(%{topology: :centralized}))
    assert evaluated.decision == :hold
    assert :local_registration_absent in evaluated.reasons
    assert :onsite_approval_absent in evaluated.reasons
  end

  test "allows centralized topology with local registration and approval" do
    record =
      topology(%{topology: :centralized, local_registration: true, onsite_approval: true})

    assert %{decision: :allow} = decide(record)
  end

  test "denies unverified need" do
    evaluated = decide(topology(%{need_verified: false}))
    assert evaluated.decision == :deny
    assert :need_unverified in evaluated.reasons
  end

  test "allows distributed environment with integrity controls" do
    assert %{decision: :allow, reasons: []} = decide(environment())
  end

  test "denies environment without integrity controls" do
    evaluated = decide(environment(%{integrity_controls: false}))
    assert evaluated.decision == :deny
    assert :integrity_controls_absent in evaluated.reasons
  end

  test "denies insecure connections and unprotected transfer" do
    evaluated = decide(environment(%{secure_connections: false, transfer_protected: false}))
    assert evaluated.decision == :deny
    assert :connections_insecure in evaluated.reasons
    assert :transfer_unprotected in evaluated.reasons
  end

  test "holds when proxy identity hides the agent" do
    evaluated =
      decide(environment(%{proxy_hides_identity: true, agent_identity_known: false}))

    assert evaluated.decision == :hold
    assert :agent_proxy_confused in evaluated.reasons
  end

  test "allows requirements with standards and open format" do
    assert %{decision: :allow, reasons: []} = decide(requirements())
  end

  test "denies requirements without need to know" do
    evaluated = decide(requirements(%{need_to_know: false}))
    assert evaluated.decision == :deny
    assert :need_to_know_absent in evaluated.reasons
  end

  test "holds proprietary format lock" do
    evaluated = decide(requirements(%{open_format: false}))
    assert evaluated.decision == :hold
    assert :proprietary_format_locked in evaluated.reasons
  end

  test "allows distributed processing with verified remote hosts" do
    assert %{decision: :allow, reasons: []} = decide(processing())
  end

  test "denies unverified remote host acting as gateway" do
    evaluated = decide(processing(%{remote_host_verified: false, gateway_blocked: false}))
    assert evaluated.decision == :deny
    assert :remote_host_unverified in evaluated.reasons
    assert :gateway_open in evaluated.reasons
  end

  test "denies unmaintained entry points and uncontrolled synchronization" do
    evaluated =
      decide(processing(%{entry_points_maintained: false, synchronization_controlled: false}))

    assert evaluated.decision == :deny
    assert :entry_points_unmaintained in evaluated.reasons
    assert :synchronization_uncontrolled in evaluated.reasons
  end

  test "allows reviewed cryptosystem with confusion and diffusion" do
    assert %{decision: :allow, reasons: []} = decide(cryptosystem())
  end

  test "denies unbounded recipient" do
    evaluated = decide(cryptosystem(%{intended_recipient_only: false}))
    assert evaluated.decision == :deny
    assert :recipient_unbounded in evaluated.reasons
  end

  test "allows full entropy key" do
    assert %{decision: :allow, reasons: []} = decide(entropy())
  end

  test "denies entropy below minimum and below key length" do
    evaluated = decide(entropy(%{entropy_bits: 64}))
    assert evaluated.decision == :deny
    assert :entropy_below_minimum in evaluated.reasons
    assert :entropy_below_key_length in evaluated.reasons
  end

  test "denies entropy below a longer key" do
    evaluated = decide(entropy(%{entropy_bits: 128, key_bits: 256}))
    assert evaluated.decision == :deny
    assert :entropy_below_key_length in evaluated.reasons
    refute :entropy_below_minimum in evaluated.reasons
  end

  test "allows hybrid technique on sensitive data" do
    assert %{decision: :allow, reasons: []} = decide(technique())
  end

  test "denies rotation cipher on sensitive data" do
    evaluated = decide(technique(%{technique: :rotation, frequency_resistant: false}))
    assert evaluated.decision == :deny
    assert :classical_cipher_on_sensitive_data in evaluated.reasons
    assert :frequency_analysis_exposed in evaluated.reasons
  end

  test "denies arbitrary substitution exposed to frequency analysis" do
    evaluated =
      decide(
        technique(%{
          technique: :arbitrary_substitution,
          sensitive_data: false,
          frequency_resistant: false
        })
      )

    assert evaluated.decision == :deny
    assert :frequency_analysis_exposed in evaluated.reasons
  end

  test "holds xor with unproven random key" do
    evaluated = decide(technique(%{technique: :xor, truly_random: false}))
    assert evaluated.decision == :hold
    assert :xor_key_not_random in evaluated.reasons
  end

  test "allows one time pad with equal random single use key" do
    assert %{decision: :allow, reasons: []} = decide(pad())
  end

  test "denies reused or short pad key" do
    evaluated = decide(pad(%{key_bytes: 999, key_reused: true}))
    assert evaluated.decision == :deny
    assert :pad_key_shorter_than_plaintext in evaluated.reasons
    assert :pad_key_reused in evaluated.reasons
  end

  test "denies unsecured pads" do
    evaluated = decide(pad(%{pads_secure: false}))
    assert evaluated.decision == :deny
    assert :pads_unsecured in evaluated.reasons
  end

  test "allows planned cryptography lifecycle" do
    assert %{decision: :allow, reasons: []} = decide(lifecycle())
  end

  test "denies unmanaged keys in lifecycle" do
    evaluated = decide(lifecycle(%{key_managed: false}))
    assert evaluated.decision == :deny
    assert :key_unmanaged in evaluated.reasons
  end

  test "summarizes mixed records" do
    {:ok, result} =
      DistributedCryptography.evaluate(%{
        records: [
          topology(),
          entropy(%{entropy_bits: 32}),
          lifecycle(%{limitations_known: false})
        ]
      })

    assert result.summary == %{
             total: 3,
             allowed: 1,
             held: 1,
             denied: 1,
             distributed: 1,
             sensitive: 0
           }
  end

  test "rejects invalid requests" do
    assert {:error, :invalid_request} = DistributedCryptography.evaluate(%{})
    assert {:error, :invalid_request} = DistributedCryptography.evaluate(%{records: []})

    assert {:error, :invalid_request} =
             DistributedCryptography.evaluate(%{records: [%{kind: :unknown}]})

    assert {:error, :invalid_request} = DistributedCryptography.evaluate("records")

    assert {:error, :invalid_request} =
             DistributedCryptography.evaluate(%{records: [entropy(%{entropy_bits: -1})]})

    assert {:error, :invalid_request} =
             DistributedCryptography.evaluate(%{records: [pad(%{key_reused: "no"})]})
  end
end
