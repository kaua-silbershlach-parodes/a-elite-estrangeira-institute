defmodule Mix.Tasks.Sbom do
  @moduledoc """
  Generates a CycloneDX SBOM for the build.

  Reads `mix.lock` and `Cargo.lock` and writes `priv/sbom.json`.
  """

  @shortdoc "Generates a CycloneDX SBOM (priv/sbom.json)"

  use Mix.Task

  @impl Mix.Task
  def run(_args) do
    root = project_root()
    mix_components = mix_lock_components(Path.join(root, "mix.lock"))
    cargo_components = cargo_lock_components(Path.join(root, "Cargo.lock"))
    components = Enum.sort_by(mix_components ++ cargo_components, & &1["name"])
    bom = build_bom(Mix.Project.config()[:version], components)
    out = Path.join([root, "priv", "sbom.json"])
    File.mkdir_p!(Path.dirname(out))
    File.write!(out, Jason.encode!(bom, pretty: true))
    Mix.shell().info("SBOM written to #{out} (#{length(components)} components)")
  end

  defp project_root do
    Mix.Project.project_file() |> Path.dirname()
  end

  defp mix_lock_components(lock_path) do
    content = File.read!(lock_path)
    hex = Regex.scan(~r/^\s*"([^"]+)": \{:hex, :[^,]+, "([^"]+)", "([^"]+)"/m, content)
    git = Regex.scan(~r/^\s*"([^"]+)": \{:git, "([^"]+)", "([^"]+)", \[([^\]]*)\]\}/m, content)

    hex_components =
      Enum.map(hex, fn [_, name, version, checksum] -> hex_component(name, version, checksum) end)

    git_components =
      Enum.map(git, fn [_, name, url, commit_sha, opts] ->
        git_component(name, url, commit_sha, opts)
      end)

    hex_components ++ git_components
  end

  defp hex_component(name, version, checksum) do
    %{
      "type" => "library",
      "name" => name,
      "version" => version,
      "purl" => "pkg:hex/#{name}@#{version}",
      "hashes" => [%{"alg" => "SHA-256", "content" => checksum}]
    }
  end

  defp git_component(name, url, commit_sha, opts) do
    version =
      case Regex.run(~r/tag: "([^"]+)"/, opts) do
        [_, tag] -> tag
        _ -> commit_sha
      end

    %{
      "type" => "library",
      "name" => name,
      "version" => version,
      "purl" => git_purl(url, version),
      "hashes" => [%{"alg" => "SHA-1", "content" => commit_sha}]
    }
  end

  defp git_purl(url, version) do
    case Regex.run(~r{github\.com/([^/]+)/([^/]+?)(?:\.git)?$}, url) do
      [_, owner, repo] -> "pkg:github/#{owner}/#{repo}@#{version}"
      _ -> "pkg:generic/#{version}"
    end
  end

  defp cargo_lock_components(lock_path) do
    lock_path
    |> File.read!()
    |> String.split("[[package]]")
    |> Enum.map(&parse_cargo_package/1)
    |> Enum.reject(&is_nil/1)
    |> Enum.reject(&(&1["name"] == "a_elite_estrangeira"))
  end

  defp parse_cargo_package(block) do
    with [_, name] <- Regex.run(~r/^name = "([^"]+)"/m, block),
         [_, version] <- Regex.run(~r/^version = "([^"]+)"/m, block) do
      checksum =
        case Regex.run(~r/^checksum = "([^"]+)"/m, block) do
          [_, c] -> c
          _ -> nil
        end

      base = %{
        "type" => "library",
        "name" => name,
        "version" => version,
        "purl" => "pkg:cargo/#{name}@#{version}"
      }

      if is_binary(checksum) do
        Map.put(base, "hashes", [%{"alg" => "SHA-256", "content" => checksum}])
      else
        base
      end
    else
      _ -> nil
    end
  end

  defp build_bom(app_version, components) do
    %{
      "bomFormat" => "CycloneDX",
      "specVersion" => "1.6",
      "version" => 1,
      "metadata" => %{
        "timestamp" => DateTime.utc_now() |> DateTime.to_iso8601(),
        "component" => %{
          "type" => "application",
          "name" => "a_elite_estrangeira",
          "version" => app_version
        }
      },
      "components" => components
    }
  end
end
