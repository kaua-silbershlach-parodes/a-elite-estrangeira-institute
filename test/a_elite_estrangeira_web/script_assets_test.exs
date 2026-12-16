defmodule AEliteEstrangeiraWeb.ScriptAssetsTest do
  use ExUnit.Case, async: true

  alias AEliteEstrangeiraWeb.ScriptAssets

  test "hashed bundle path resolves to body" do
    path = ScriptAssets.hashed_path("71V03zxoJvkhJ9MHcPhY4uvq.js")
    assert String.starts_with?(path, "/assets/js/")
    digest = path |> Path.basename() |> String.trim_trailing(".js")
    assert byte_size(ScriptAssets.body_for_digest(digest)) > 200_000
    assert ScriptAssets.body_for_digest("00000000000000000000000000000000") == nil
  end
end
