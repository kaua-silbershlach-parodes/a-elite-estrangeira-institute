defmodule AEliteEstrangeiraWeb.PlugsTest do
  use ExUnit.Case, async: true
  import Plug.Test
  alias AEliteEstrangeiraWeb.Plugs.{CspNonce, IlluminatiSiteThemeBoot}
  test "csp nonce fresh and assigned" do
    a = CspNonce.call(conn(:get, "/"), []); b = CspNonce.call(conn(:get, "/"), [])
    assert a.assigns.csp_nonce == a.private.csp_nonce
    assert a.assigns.csp_nonce != b.assigns.csp_nonce
  end
  test "theme preference normalization" do
    assert IlluminatiSiteThemeBoot.preference("dark") == "dark"
    assert IlluminatiSiteThemeBoot.preference("bad") == "light"
    assert IlluminatiSiteThemeBoot.theme_class("system") == nil
  end
end
