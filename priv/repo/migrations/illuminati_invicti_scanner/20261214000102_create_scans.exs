defmodule AEliteEstrangeira.Repo.Migrations.IlluminatiInvictiScanner.CreateScans do
  use Ecto.Migration

  def change do
    create table(:illuminati_invicti_scanner_scans) do
      add :target_ref, :string
      add :scan_ref, :string
      add :status, :string, null: false, default: "observed"
      add :findings_count, :integer, default: 0

      timestamps()
    end

    create index(:illuminati_invicti_scanner_scans, [:status])
  end
end
