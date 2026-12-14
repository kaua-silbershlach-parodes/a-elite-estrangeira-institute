defmodule AEliteEstrangeira.Repo.Migrations.IlluminatiDarkWebMonitoring.CreateImpactReports do
  use Ecto.Migration

  def change do
    create table(:illuminati_dark_web_monitoring_impact_reports) do
      add :matrix_hash, :string, null: false
      add :findings_count, :integer, default: 0
      add :revoked_count, :integer, default: 0
      add :status, :string, null: false, default: "observed"

      timestamps()
    end

    create index(:illuminati_dark_web_monitoring_impact_reports, [:status])
  end
end
