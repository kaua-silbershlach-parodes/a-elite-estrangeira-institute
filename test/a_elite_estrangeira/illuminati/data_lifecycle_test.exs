defmodule AEliteEstrangeira.Illuminati.DataLifecycleTest do
  use ExUnit.Case, async: true

  alias AEliteEstrangeira.Illuminati.DataLifecycle

  defp data_owner(overrides \\ %{}) do
    Map.merge(
      %{
        kind: :data_owner,
        management_role: true,
        classification_assigned: true,
        controls_ensured: true,
        review_days: 90,
        access_approver: true,
        deputy_named: true,
        accountability_retained: true
      },
      overrides
    )
  end

  defp custodian(overrides \\ %{}) do
    Map.merge(
      %{
        kind: :custodian,
        owner_directed: true,
        backups_tested: true,
        restore_tested: true,
        patching_current: true,
        endpoint_maintained: true,
        classification_administered: true
      },
      overrides
    )
  end

  defp retention(overrides \\ %{}) do
    Map.merge(
      %{
        kind: :retention,
        retention_days: 365,
        age_days: 30,
        destruction_defined: true,
        consistent_policy: true,
        central_stores_covered: true,
        local_archives_covered: true,
        purge_after_expiry: true
      },
      overrides
    )
  end

  defp reuse(overrides \\ %{}) do
    Map.merge(
      %{
        kind: :reuse,
        media: :hard_drive,
        sanitization: :purging,
        destination: :external,
        classification_known: true,
        remanence_assessed: true,
        copies_inventoried: true,
        sanitization_verified: true
      },
      overrides
    )
  end

  test "accountable data owner with deputy and review is allowed" do
    assert {:ok, %{records: [%{decision: :allow, reasons: [], score: 100}]}} =
             DataLifecycle.evaluate(%{records: [data_owner()]})
  end

  test "delegated accountability is denied" do
    assert {:ok, %{records: [%{decision: :deny, reasons: reasons}]}} =
             DataLifecycle.evaluate(%{records: [data_owner(%{accountability_retained: false})]})

    assert :accountability_delegated in reasons
  end

  test "stale access review is held" do
    assert {:ok, %{records: [%{decision: :hold, reasons: [:access_review_overdue]}]}} =
             DataLifecycle.evaluate(%{records: [data_owner(%{review_days: 400})]})
  end

  test "system owner maintains plan and delegates hands-on work" do
    record = %{
      kind: :system_owner,
      security_plan: true,
      plan_maintained: true,
      training_ensured: true,
      update_on_change: true,
      controls_assessed: true,
      custodian_delegated: true,
      data_owner_coordinated: true
    }

    assert {:ok, %{records: [%{decision: :allow}]}} =
             DataLifecycle.evaluate(%{records: [record]})
  end

  test "custodian executes but never decides" do
    assert {:ok, %{records: [%{decision: :allow}]}} =
             DataLifecycle.evaluate(%{records: [custodian()]})

    assert {:ok, %{records: [%{decision: :deny, reasons: reasons}]}} =
             DataLifecycle.evaluate(%{records: [custodian(%{decision_authority: true})]})

    assert :custodian_decides in reasons
  end

  test "untested restore holds the custodian" do
    assert {:ok, %{records: [%{decision: :hold, reasons: [:restore_untested]}]}} =
             DataLifecycle.evaluate(%{records: [custodian(%{restore_tested: false})]})
  end

  test "user sharing credentials is denied" do
    record = %{
      kind: :user,
      access_granted: true,
      policy_adhered: true,
      acceptable_use: true,
      labels_used: true,
      strong_password: true,
      workstation_locked: true,
      trained: true,
      incident_reporting: true,
      credential_sharing: true,
      company_use_only: true
    }

    assert {:ok, %{records: [%{decision: :deny, reasons: [:credentials_shared]}]}} =
             DataLifecycle.evaluate(%{records: [record]})
  end

  test "excessive sensitive collection is held" do
    record = %{
      kind: :collection,
      sensitive: true,
      minimum_necessary: false,
      lawful_fair: true,
      subject_knowledge: true,
      purpose_defined: true,
      quality_current: true,
      roles_defined: true
    }

    assert {:ok, %{records: [%{decision: :hold, reasons: [:collection_excessive]}]}} =
             DataLifecycle.evaluate(%{records: [record]})
  end

  test "external processor without written contract is denied" do
    record = %{
      kind: :processing,
      external_processor: true,
      controller_accountable: true,
      instructions_only: true,
      security_terms: true,
      processor_security_verified: true
    }

    assert {:ok, %{records: [%{decision: :deny, reasons: [:contract_missing]}]}} =
             DataLifecycle.evaluate(%{records: [record]})
  end

  test "bounded retention covering local archives is allowed" do
    assert {:ok, %{records: [%{decision: :allow}]}} =
             DataLifecycle.evaluate(%{records: [retention()]})
  end

  test "legal hold stops scheduled destruction" do
    record = retention(%{legal_hold: true, destruction_scheduled: true, age_days: 900})

    assert {:ok, %{records: [%{decision: :deny, reasons: [:legal_hold_destruction]}]}} =
             DataLifecycle.evaluate(%{records: [record]})
  end

  test "expired retention without hold is held for purge" do
    assert {:ok, %{records: [%{decision: :hold, reasons: [:retention_expired_unpurged]}]}} =
             DataLifecycle.evaluate(%{records: [retention(%{age_days: 900})]})
  end

  test "uncovered local archives are held" do
    assert {:ok, %{records: [%{decision: :hold, reasons: [:local_archives_uncovered]}]}} =
             DataLifecycle.evaluate(%{records: [retention(%{local_archives_covered: false})]})
  end

  test "purged verified media may leave externally" do
    assert {:ok, %{records: [%{decision: :allow}], summary: %{external: 1}}} =
             DataLifecycle.evaluate(%{records: [reuse()]})
  end

  test "clearing alone cannot send media externally" do
    assert {:ok, %{records: [%{decision: :deny, reasons: reasons}]}} =
             DataLifecycle.evaluate(%{records: [reuse(%{sanitization: :clearing})]})

    assert :external_clearing_insufficient in reasons
  end

  test "degaussing flash media is a method mismatch" do
    assert {:ok, %{records: [%{decision: :hold, reasons: [:method_media_mismatch]}]}} =
             DataLifecycle.evaluate(%{records: [reuse(%{media: :flash})]})
  end

  test "paper must be destroyed, not cleared" do
    record = reuse(%{media: :paper, sanitization: :clearing, destination: :internal_same_class})

    assert {:ok, %{records: [%{decision: :hold, reasons: [:paper_not_destroyed]}]}} =
             DataLifecycle.evaluate(%{records: [record]})
  end

  test "unsanitized media reuse is denied" do
    assert {:ok, %{records: [%{decision: :deny, reasons: reasons}]}} =
             DataLifecycle.evaluate(%{records: [reuse(%{sanitization: :none})]})

    assert :media_unsanitized in reasons
  end

  test "volatile memory cannot promise persistence" do
    record = %{
      kind: :storage,
      storage_class: :dram,
      volatility_known: true,
      power_loss_plan: true,
      expects_persistence: true
    }

    assert {:ok, %{records: [%{decision: :deny, reasons: [:volatile_persistence_expected]}]}} =
             DataLifecycle.evaluate(%{records: [record]})
  end

  test "keys in memory need cold boot care and zeroization" do
    record = %{
      kind: :storage,
      storage_class: :sram,
      volatility_known: true,
      power_loss_plan: true,
      keys_in_memory: true
    }

    assert {:ok, %{records: [%{decision: :hold, reasons: reasons}]}} =
             DataLifecycle.evaluate(%{records: [record]})

    assert :cold_boot_unconsidered in reasons
    assert :keys_not_zeroized in reasons
  end

  test "sequential storage cannot serve random access" do
    record = %{
      kind: :storage,
      storage_class: :sequential,
      access_pattern: :random,
      volatility_known: true
    }

    assert {:ok, %{records: [%{decision: :hold, reasons: [:sequential_random_access]}]}} =
             DataLifecycle.evaluate(%{records: [record]})
  end

  test "summary counts decisions across kinds" do
    records = [data_owner(), custodian(%{decision_authority: true}), retention(%{age_days: 900})]

    assert {:ok, %{summary: %{total: 3, allowed: 1, held: 1, denied: 1}}} =
             DataLifecycle.evaluate(%{records: records})
  end

  test "invalid requests are rejected" do
    assert {:error, :invalid_request} = DataLifecycle.evaluate(%{records: []})
    assert {:error, :invalid_request} = DataLifecycle.evaluate(%{records: [%{kind: :unknown}]})
    assert {:error, :invalid_request} = DataLifecycle.evaluate(%{})

    assert {:error, :invalid_request} =
             DataLifecycle.evaluate(%{records: [data_owner(%{review_days: -1})]})
  end
end
