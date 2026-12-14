defmodule AEliteEstrangeira.Repo.Migrations.IlluminatiCareerControl.CreateResumeVersions do
  use Ecto.Migration

  def change do
    create table(:illuminati_career_control_resume_versions) do
      add :file_hash, :string, null: false
      add :status, :string, null: false, default: "observed"
      add :applications_count, :integer, default: 0

      timestamps()
    end

    create index(:illuminati_career_control_resume_versions, [:status])
  end
end
