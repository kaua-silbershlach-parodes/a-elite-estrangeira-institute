defmodule AEliteEstrangeiraInstituteBackend.MixProject do
  use Mix.Project

  def project do
    [
      app: :a_elite_estrangeira_institute_backend,
      version: "1.0.1",
      elixir: "~> 1.14",
      start_permanent: Mix.env() == :prod,
      deps: []
    ]
  end

  def application do
    [
      extra_applications: [:logger],
      mod: {AEliteEstrangeiraInstituteBackend.Application, []}
    ]
  end
end
