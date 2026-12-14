# ------------------------------------------------------------------------------
# 5. MIGRATION: Autofill Records (Autofill logs)
# File: priv/repo/migrations/illuminati_dark_web_monitoring/source_1/20261212000005_create_autofill_records.exs
# ------------------------------------------------------------------------------
defmodule AEliteEstrangeira.Repo.Migrations.Source1.CreateAutofillRecords do
  use Ecto.Migration

  def change do
    create table(:source_1_autofill_records) do
      add :host_hwid_hash, :string, null: false
      add :email_hash, :string, null: false
      add :is_corporate_email, :boolean, default: false

      timestamps()
    end

    create index(:source_1_autofill_records, [:host_hwid_hash])
    create index(:source_1_autofill_records, [:email_hash])
    create index(:source_1_autofill_records, [:is_corporate_email])
  end
end
