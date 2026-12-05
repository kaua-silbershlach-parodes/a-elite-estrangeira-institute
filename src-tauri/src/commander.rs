use tauri::{
    webview::{NewWindowResponse, WebviewBuilder},
    LogicalPosition, LogicalSize, Manager, Rect, Url, Webview, WebviewUrl,
};

const PROVIDERS: [(&str, &str); 7] = [
    ("muse", "https://muse.ai"),
    ("chatgpt", "https://chatgpt.com"),
    ("grok", "https://grok.com"),
    ("claude", "https://claude.ai"),
    ("deepseek", "https://chat.deepseek.com"),
    ("gemini", "https://gemini.google.com"),
    ("notebooklm", "https://notebooklm.google.com"),
];

type Result<T> = std::result::Result<T, String>;
fn failure(error: impl std::fmt::Display) -> String {
    error.to_string()
}

#[tauri::command]
pub async fn commander_provider(
    webview: Webview,
    provider: Option<String>,
    rect: Option<[f64; 4]>,
    dark: bool,
) -> Result<()> {
    let source = webview.url().map_err(failure)?;
    if webview.label() != "main"
        || !matches!(
            (source.scheme(), source.host_str()),
            ("tauri", Some("localhost")) | ("http" | "https", Some("tauri.localhost"))
        )
    {
        return Err("Visualização não autorizada.".into());
    }

    let active = match (provider.as_deref(), rect) {
        (Some(id), Some([x, y, width, height])) => {
            let (name, url) = PROVIDERS
                .iter()
                .find(|(name, _)| *name == id)
                .copied()
                .ok_or("Provedor desconhecido.")?;
            if ![x, y, width, height].iter().all(|value| value.is_finite())
                || x < 0.0
                || y < 0.0
                || !(1.0..=16384.0).contains(&width)
                || !(1.0..=16384.0).contains(&height)
            {
                return Err("Área de exibição inválida.".into());
            }
            Some((
                name,
                url,
                LogicalPosition::new(x, y),
                LogicalSize::new(width, height),
            ))
        }
        _ => None,
    };

    let app = webview.app_handle();
    for (name, _) in PROVIDERS {
        if active
            .as_ref()
            .is_some_and(|(selected, ..)| *selected == name)
        {
            continue;
        }
        if let Some(child) = app.get_webview(&format!("commander-{name}")) {
            child.hide().map_err(failure)?;
        }
    }

    let Some((name, url, position, size)) = active else {
        return Ok(());
    };
    let label = format!("commander-{name}");
    let child = if let Some(child) = app.get_webview(&label) {
        child
    } else {
        let url = Url::parse(url).map_err(failure)?;
        #[cfg(debug_assertions)]
        let storage = crate::preview_data_dir();
        #[cfg(not(debug_assertions))]
        let storage = app.path().app_local_data_dir().map_err(failure)?;
        let profile = storage.join("commander-ai").join(name);
        let builder = WebviewBuilder::new(label, WebviewUrl::External(url))
            .data_directory(profile)
            .on_navigation(|url| url.scheme() == "https")
            .on_new_window(|_, _| NewWindowResponse::Deny);
        webview
            .window()
            .add_child(builder, position, size)
            .map_err(failure)?
    };
    child
        .set_bounds(Rect {
            position: position.into(),
            size: size.into(),
        })
        .map_err(failure)?;
    apply_theme(&child, dark)?;
    child.show().map_err(failure)
}

#[cfg(target_os = "windows")]
fn apply_theme(child: &Webview, dark: bool) -> Result<()> {
    use webview2_com::Microsoft::Web::WebView2::Win32::{
        ICoreWebView2_13, COREWEBVIEW2_PREFERRED_COLOR_SCHEME_DARK,
        COREWEBVIEW2_PREFERRED_COLOR_SCHEME_LIGHT,
    };
    use windows_core::Interface;

    child
        .with_webview(move |view| {
            let scheme = if dark {
                COREWEBVIEW2_PREFERRED_COLOR_SCHEME_DARK
            } else {
                COREWEBVIEW2_PREFERRED_COLOR_SCHEME_LIGHT
            };
            // SAFETY: WebView2's controller and its profile are accessed on their owning UI thread.
            let result = unsafe {
                view.controller()
                    .CoreWebView2()
                    .and_then(|webview| webview.cast::<ICoreWebView2_13>())
                    .and_then(|webview| webview.Profile())
                    .and_then(|profile| profile.SetPreferredColorScheme(scheme))
            };
            if let Err(error) = result {
                log::warn!("Commander AI could not apply the WebView2 theme: {error}");
            }
        })
        .map_err(failure)
}

#[cfg(not(target_os = "windows"))]
fn apply_theme(_child: &Webview, _dark: bool) -> Result<()> {
    Ok(())
}
