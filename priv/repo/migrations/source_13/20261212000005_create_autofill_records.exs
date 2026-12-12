# ------------------------------------------------------------------------------
# 5. MIGRATION: Autofill Records (Autofill logs)
# File: priv/repo/migrations/20261212000005_create_autofill_records.exs
# ------------------------------------------------------------------------------
defmodule AEliteEstrangeira.Repo.Migrations.Source13.CreateAutofillRecords do
  use Ecto.Migration

  def change do
    create table(:source_13_autofill_records) do
      add :host_hwid_hash, :string, null: false
      add :email_hash, :string, null: false
      add :is_corporate_email, :boolean, default: false

      timestamps()
    end

    create index(:source_13_autofill_records, [:host_hwid_hash])
    create index(:source_13_autofill_records, [:email_hash])
    create index(:source_13_autofill_records, [:is_corporate_email])
  end
end
