# Source 1 migration: matrix convergence fingerprints.
# Structural shape, score and flags only; source identity never stored.
defmodule AEliteEstrangeira.Repo.Migrations.IlluminatiDarkWebMonitoring.Source1.CreateSourceConvergences do
  use Ecto.Migration

  def change do
    create table(:illuminati_dark_web_monitoring_source_1_source_convergences) do
      add :matrix_hash, :string, null: false
      add :style_family, :string
      add :convergence_score, :integer, default: 0
      add :depth, :integer, default: 0
      add :file_count, :integer, default: 0
      add :flags, {:array, :string}, default: []

      timestamps()
    end

    create unique_index(:illuminati_dark_web_monitoring_source_1_source_convergences, [:matrix_hash])
    create index(:illuminati_dark_web_monitoring_source_1_source_convergences, [:style_family])
  end
end
