defmodule AEliteEstrangeira.Repo.Migrations.IlluminatiInvictiBrowser.CreateBrowserSessions do
  use Ecto.Migration

  def change do
    create table(:illuminati_invicti_browser_browser_sessions) do
      add :url_hash, :string, null: false
      add :target_ref, :string
      add :status, :string, null: false, default: "observed"

      timestamps()
    end

    create index(:illuminati_invicti_browser_browser_sessions, [:status])
  end
end
