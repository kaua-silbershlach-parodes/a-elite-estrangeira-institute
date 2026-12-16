defmodule AEliteEstrangeira.Illuminati.CertificateLifecycleTest do
  use ExUnit.Case, async: true

  alias AEliteEstrangeira.Illuminati.CertificateLifecycle

  defp evaluate(records), do: CertificateLifecycle.evaluate(%{records: records})

  test "trusted offline hierarchy allows" do
    assert {:ok, %{records: [%{decision: :allow}]}} =
             evaluate([
               %{
                 kind: :trust_hierarchy,
                 root_trusted: true,
                 root_offline: true,
                 chain_validated: true
               }
             ])
  end

  test "untrusted root denies" do
    assert {:ok, %{records: [%{decision: :deny, reasons: reasons}]}} =
             evaluate([%{kind: :trust_hierarchy, chain_validated: true}])

    assert :root_untrusted in reasons
  end

  test "complete lifecycle allows and stages are ordered" do
    assert CertificateLifecycle.lifecycle_stages() |> hd() == :registration

    assert {:ok, %{records: [%{decision: :allow}]}} =
             evaluate([
               %{
                 kind: :certificate_lifecycle,
                 identity_registered: true,
                 certificate_signed: true,
                 validity_current: true,
                 purpose_matches: true,
                 serial_present: true,
                 extensions_checked: true,
                 revocation_checked: true
               }
             ])
  end

  test "expired or wrong purpose certificate denies" do
    assert {:ok, %{records: [%{decision: :deny}]}} =
             evaluate([
               %{
                 kind: :certificate_lifecycle,
                 identity_registered: true,
                 certificate_signed: true,
                 revocation_checked: true
               }
             ])
  end

  test "high value key in software denies, hardware allows" do
    assert {:ok, %{records: [%{decision: :deny}]}} =
             evaluate([%{kind: :key_storage, storage: :software, authority_key: true}])

    assert {:ok, %{records: [%{decision: :allow}]}} =
             evaluate([%{kind: :key_storage, storage: :hardware, authority_key: true}])
  end

  test "key management requires protected lifecycle and training" do
    assert {:ok, %{records: [%{decision: :allow}]}} =
             evaluate([
               %{
                 kind: :key_management,
                 generation_protected: true,
                 distribution_protected: true,
                 use_audited: true,
                 destruction_defined: true,
                 holder_trained: true
               }
             ])

    assert {:ok, %{records: [%{decision: :hold}]}} =
             evaluate([
               %{
                 kind: :key_management,
                 generation_protected: true,
                 distribution_protected: true,
                 use_audited: true,
                 destruction_defined: true
               }
             ])
  end

  test "escrowed signing key denies, split recovery allows" do
    base = %{
      kind: :key_recovery,
      split_custody: true,
      separation_of_duties: true,
      circumstances_defined: true,
      use_audited: true
    }

    assert {:ok, %{records: [%{decision: :allow}]}} = evaluate([base])
    assert {:ok, %{records: [%{decision: :deny}]}} = evaluate([Map.put(base, :signing_key, true)])
  end

  test "online revocation preferred, list legacy, stale denies" do
    assert {:ok, %{records: [%{decision: :allow, status: :preferred}]}} =
             evaluate([
               %{
                 kind: :revocation_check,
                 revocation: :online_status,
                 revocation_checked: true,
                 status_fresh: true
               }
             ])

    assert {:ok, %{records: [%{decision: :hold, status: :legacy}]}} =
             evaluate([
               %{
                 kind: :revocation_check,
                 revocation: :list,
                 revocation_checked: true,
                 status_fresh: true
               }
             ])

    assert {:ok, %{records: [%{decision: :deny}]}} =
             evaluate([%{kind: :revocation_check, revocation: :none}])
  end

  test "decentralized trust needs introducer and personal verification" do
    assert {:ok, %{records: [%{decision: :allow}]}} =
             evaluate([
               %{kind: :decentralized_trust, introducer_signed: true, personally_verified: true}
             ])

    assert {:ok, %{records: [%{decision: :hold}]}} =
             evaluate([%{kind: :decentralized_trust, introducer_signed: true}])
  end

  test "modern transport allows, legacy protocol denies" do
    base = %{
      kind: :transport_encryption,
      protocol: :tls_1_3,
      certificate_validated: true,
      name_matches: true,
      revocation_checked: true,
      session_key_established: true,
      finished_confirmed: true,
      strong_cipher: true
    }

    assert {:ok, %{records: [%{decision: :allow, status: :preferred}]}} = evaluate([base])

    assert {:ok, %{records: [%{decision: :deny, status: :legacy}]}} =
             evaluate([%{base | protocol: :ssl_3_0}])
  end

  test "invalid requests rejected" do
    assert {:error, :invalid_request} = CertificateLifecycle.evaluate(%{records: []})
    assert {:error, :invalid_request} = evaluate([%{kind: :unknown}])
    assert {:error, :invalid_request} = CertificateLifecycle.evaluate(nil)
  end

  test "summary counts decisions" do
    assert {:ok, %{summary: %{total: 2, allowed: 1, denied: 1}}} =
             evaluate([
               %{kind: :key_storage, storage: :hardware},
               %{kind: :key_storage, storage: :software, high_value_key: true}
             ])
  end
end
