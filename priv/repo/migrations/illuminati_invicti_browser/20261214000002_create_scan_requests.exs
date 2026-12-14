defmodule AEliteEstrangeira.Repo.Migrations.IlluminatiInvictiBrowser.CreateScanRequests do
  use Ecto.Migration

  def change do
    create table(:illuminati_invicti_browser_scan_requests) do
      add :target_ref, :string
      add :scan_ref, :string
      add :status, :string, null: false, default: "observed"

      timestamps()
    end

    create index(:illuminati_invicti_browser_scan_requests, [:status])
  end
end
