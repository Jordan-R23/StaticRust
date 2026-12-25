use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use pe_inspector::{InspectOptions, inspect};
use tao::dpi::PhysicalSize;
use tao::event::{Event, WindowEvent};
use tao::event_loop::{ControlFlow, EventLoopBuilder};
use tao::platform::windows::WindowBuilderExtWindows;
use tao::window::{CursorIcon, Icon, ResizeDirection, Theme, WindowBuilder};
use tiny_http::{Header, Method, Request, Response, Server, StatusCode};
use wry::WebViewBuilder;

enum UserEvent {
    Minimize,
    Maximize,
    DragWindow,
    CloseWindow,
    MouseDown(i32, i32),
    MouseMove(i32, i32),
}

const MAX_BYTES: usize = 256 * 1024 * 1024;
const MAX_STRINGS: usize = 50_000;

fn file_too_large() -> String {
    format!("The file is larger than {} MB.", MAX_BYTES / (1024 * 1024))
}
const HEX_CAP: u64 = 4096;

struct Session {
    report: Option<serde_json::Value>,
    bytes: Vec<u8>,
}

pub fn launch(initial: Option<PathBuf>) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let ui_root = ui_root()?;
    let state = match initial {
        Some(path) => load_path(&path)?,
        None => match pick_file() {
            Some(path) => load_path(&path)?,
            None => Session {
                report: None,
                bytes: Vec::new(),
            },
        },
    };
    let session = Arc::new(Mutex::new(state));
    let server = Server::http("127.0.0.1:0")
        .map_err(|err| format!("failed to open the window listener: {err}"))?;
    let addr = server
        .server_addr()
        .to_ip()
        .ok_or("window listener has no local address")?;
    let ui_for_thread = ui_root.clone();
    let session_for_thread = Arc::clone(&session);
    thread::spawn(move || {
        for request in server.incoming_requests() {
            handle(request, &ui_for_thread, &session_for_thread);
        }
    });

    let event_loop = EventLoopBuilder::<UserEvent>::with_user_event().build();
    let icon = app_icon()?;
    let window = WindowBuilder::new()
        .with_title("StaticRust")
        .with_decorations(false)
        .with_theme(Some(Theme::Dark))
        .with_window_icon(Some(icon.clone()))
        .with_taskbar_icon(Some(icon))
        .with_inner_size(tao::dpi::LogicalSize::new(1280.0, 800.0))
        .with_min_inner_size(tao::dpi::LogicalSize::new(720.0, 480.0))
        .build(&event_loop)
        .map_err(|err| format!("failed to create the window: {err}"))?;
    let proxy = event_loop.create_proxy();
    let webview = WebViewBuilder::new()
        .with_url(format!("http://{addr}"))
        .with_accept_first_mouse(true)
        .with_ipc_handler(move |request| dispatch_window_command(&proxy, request.body()))
        .build(&window)
        .map_err(|err| format!("failed to open the window: {err}"))?;
    let mut webview = Some(webview);

    event_loop.run(move |event, _, control_flow| {
        *control_flow = ControlFlow::Wait;
        match event {
            Event::WindowEvent {
                event: WindowEvent::CloseRequested,
                ..
            }
            | Event::UserEvent(UserEvent::CloseWindow) => {
                drop(webview.take());
                *control_flow = ControlFlow::Exit;
            }
            Event::UserEvent(UserEvent::Minimize) => window.set_minimized(true),
            Event::UserEvent(UserEvent::Maximize) => {
                window.set_maximized(!window.is_maximized());
            }
            Event::UserEvent(UserEvent::DragWindow) => {
                let _ = window.drag_window();
            }
            Event::UserEvent(UserEvent::MouseDown(x, y)) => {
                if window.is_maximized() {
                    return;
                }
                if let Some(direction) =
                    resize_direction(window.inner_size(), x, y, window.scale_factor())
                {
                    let _ = window.drag_resize_window(direction);
                }
            }
            Event::UserEvent(UserEvent::MouseMove(x, y)) => {
                let icon = if window.is_maximized() {
                    CursorIcon::Default
                } else {
                    resize_cursor(resize_direction(
                        window.inner_size(),
                        x,
                        y,
                        window.scale_factor(),
                    ))
                };
                window.set_cursor_icon(icon);
            }
            _ => {}
        }
    });
}

fn dispatch_window_command(proxy: &tao::event_loop::EventLoopProxy<UserEvent>, body: &str) {
    let event = match body {
        "minimize" => UserEvent::Minimize,
        "maximize" => UserEvent::Maximize,
        "drag_window" => UserEvent::DragWindow,
        "close" => UserEvent::CloseWindow,
        _ => {
            let Some(command) = body.split_once(':') else {
                return;
            };
            let Some((x, y)) = parse_point(command.1) else {
                return;
            };
            match command.0 {
                "mousedown" => UserEvent::MouseDown(x, y),
                "mousemove" => UserEvent::MouseMove(x, y),
                _ => return,
            }
        }
    };
    let _ = proxy.send_event(event);
}

fn parse_point(value: &str) -> Option<(i32, i32)> {
    let (x, y) = value.split_once(',')?;
    Some((x.parse().ok()?, y.parse().ok()?))
}

fn resize_direction(
    size: PhysicalSize<u32>,
    x: i32,
    y: i32,
    scale: f64,
) -> Option<ResizeDirection> {
    let inset = (5.0 * scale).round() as i32;
    let east = x >= size.width as i32 - inset;
    let south = y >= size.height as i32 - inset;
    let west = x < inset;
    let north = y < inset;
    match (north, south, west, east) {
        (true, _, true, _) => Some(ResizeDirection::NorthWest),
        (true, _, _, true) => Some(ResizeDirection::NorthEast),
        (_, true, true, _) => Some(ResizeDirection::SouthWest),
        (_, true, _, true) => Some(ResizeDirection::SouthEast),
        (true, _, _, _) => Some(ResizeDirection::North),
        (_, true, _, _) => Some(ResizeDirection::South),
        (_, _, true, _) => Some(ResizeDirection::West),
        (_, _, _, true) => Some(ResizeDirection::East),
        _ => None,
    }
}

fn resize_cursor(direction: Option<ResizeDirection>) -> CursorIcon {
    match direction {
        Some(ResizeDirection::North) => CursorIcon::NResize,
        Some(ResizeDirection::South) => CursorIcon::SResize,
        Some(ResizeDirection::West) => CursorIcon::WResize,
        Some(ResizeDirection::East) => CursorIcon::EResize,
        Some(ResizeDirection::NorthWest) => CursorIcon::NwResize,
        Some(ResizeDirection::NorthEast) => CursorIcon::NeResize,
        Some(ResizeDirection::SouthWest) => CursorIcon::SwResize,
        Some(ResizeDirection::SouthEast) => CursorIcon::SeResize,
        None => CursorIcon::Default,
    }
}

const LOGO_PNG: &[u8] = include_bytes!("../logo.png");
const ICON_MAX: u32 = 256;

fn app_icon() -> Result<Icon, Box<dyn std::error::Error + Send + Sync>> {
    let mut decoder = png::Decoder::new(std::io::Cursor::new(LOGO_PNG));
    decoder.set_transformations(png::Transformations::EXPAND | png::Transformations::STRIP_16);
    let mut reader = decoder
        .read_info()
        .map_err(|err| format!("failed to read the app icon: {err}"))?;
    let mut pixels = vec![0; reader.output_buffer_size()];
    let info = reader
        .next_frame(&mut pixels)
        .map_err(|err| format!("failed to read the app icon: {err}"))?;
    let rgba = to_rgba(&pixels[..info.buffer_size()], info.color_type)?;
    let (rgba, width, height) = fit_icon(&rgba, info.width, info.height, ICON_MAX);
    Icon::from_rgba(rgba, width, height)
        .map_err(|err| format!("failed to build the app icon: {err}").into())
}

fn to_rgba(pixels: &[u8], color: png::ColorType) -> Result<Vec<u8>, String> {
    match color {
        png::ColorType::Rgba => Ok(pixels.to_vec()),
        png::ColorType::Rgb => Ok(pixels
            .as_chunks::<3>()
            .0
            .iter()
            .flat_map(|chunk| [chunk[0], chunk[1], chunk[2], 255])
            .collect()),
        png::ColorType::Grayscale => Ok(pixels
            .iter()
            .flat_map(|sample| [*sample, *sample, *sample, 255])
            .collect()),
        png::ColorType::GrayscaleAlpha => Ok(pixels
            .as_chunks::<2>()
            .0
            .iter()
            .flat_map(|chunk| [chunk[0], chunk[0], chunk[0], chunk[1]])
            .collect()),
        png::ColorType::Indexed => Err("the app icon is still an indexed PNG".to_string()),
    }
}

fn fit_icon(rgba: &[u8], width: u32, height: u32, max_edge: u32) -> (Vec<u8>, u32, u32) {
    if width <= max_edge && height <= max_edge {
        return (rgba.to_vec(), width, height);
    }
    let longest = width.max(height);
    let target_width = (u64::from(width) * u64::from(max_edge) / u64::from(longest)).max(1) as u32;
    let target_height =
        (u64::from(height) * u64::from(max_edge) / u64::from(longest)).max(1) as u32;
    let mut fitted = vec![0; target_width as usize * target_height as usize * 4];
    for y in 0..target_height {
        let source_y = (u64::from(y) * u64::from(height) / u64::from(target_height)) as u32;
        for x in 0..target_width {
            let source_x = (u64::from(x) * u64::from(width) / u64::from(target_width)) as u32;
            let source = ((source_y * width + source_x) * 4) as usize;
            let dest = ((y * target_width + x) * 4) as usize;
            fitted[dest..dest + 4].copy_from_slice(&rgba[source..source + 4]);
        }
    }
    (fitted, target_width, target_height)
}

fn pick_file() -> Option<PathBuf> {
    rfd::FileDialog::new()
        .set_title("Choose a PE")
        .add_filter("Windows PE", &["exe", "dll", "sys", "ocx"])
        .pick_file()
}

fn load_path(path: &Path) -> Result<Session, Box<dyn std::error::Error + Send + Sync>> {
    let bytes =
        fs::read(path).map_err(|err| format!("failed to read {}: {err}", path.display()))?;
    if bytes.len() > MAX_BYTES {
        return Err(file_too_large().into());
    }
    let report = analyze_bytes(&bytes, path.display().to_string())?;
    Ok(Session {
        report: Some(report),
        bytes,
    })
}

fn analyze_bytes(
    bytes: &[u8],
    display_name: String,
) -> Result<serde_json::Value, Box<dyn std::error::Error + Send + Sync>> {
    let report = inspect(
        bytes,
        &InspectOptions {
            display_name,
            strings: true,
            iocs: true,
            max_strings: Some(MAX_STRINGS),
        },
    )?;
    let json = pe_inspector::report::render_json(&report)?;
    Ok(serde_json::from_str(&json)?)
}

fn ui_root() -> Result<PathBuf, Box<dyn std::error::Error + Send + Sync>> {
    let mut candidates = Vec::new();
    if let Some(dir) = std::env::var_os("PE_INSPECTOR_UI") {
        candidates.push(PathBuf::from(dir));
    }
    candidates.push(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("ui/out"));
    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        candidates.push(dir.join("ui"));
    }
    candidates
        .into_iter()
        .find(|dir| dir.join("index.html").is_file())
        .ok_or_else(|| "the interface was not found. In ui run: corepack pnpm build".into())
}

fn handle(request: Request, ui_root: &Path, session: &Arc<Mutex<Session>>) {
    let method = request.method().clone();
    let url = request.url().to_string();
    let path = url.split('?').next().unwrap_or("/");
    if method == Method::Get && path == "/api/session" {
        let report = session.lock().ok().and_then(|guard| guard.report.clone());
        let body = serde_json::json!({ "report": report })
            .to_string()
            .into_bytes();
        respond(request, 200, "application/json", body);
        return;
    }
    if method == Method::Post && path == "/api/inspect" {
        if let Err(failure) = inspect_upload(request, session) {
            let (request, message) = *failure;
            json_error(request, 422, &message);
        }
        return;
    }
    if method == Method::Post && path == "/api/hex" {
        hex_slice(request, session);
        return;
    }
    if method == Method::Post && path == "/api/disasm" {
        disasm_slice(request, session);
        return;
    }
    if method == Method::Post && path == "/api/xrefs" {
        xref_slice(request, session);
        return;
    }
    if method == Method::Post && path == "/api/extract" {
        extract_slice(request, session);
        return;
    }
    if method == Method::Post && path == "/api/reputation" {
        reputation(request);
        return;
    }
    if method == Method::Post && path == "/api/reopen" {
        if let Err(failure) = reopen(request, session) {
            let (request, message) = *failure;
            json_error(request, 422, &message);
        }
        return;
    }
    if method == Method::Get {
        match static_file(ui_root, path) {
            Some((bytes, content_type)) => respond(request, 200, content_type, bytes),
            None => respond(
                request,
                404,
                "text/plain; charset=utf-8",
                b"not found".to_vec(),
            ),
        }
        return;
    }
    respond(
        request,
        405,
        "text/plain; charset=utf-8",
        b"method not allowed".to_vec(),
    );
}

fn json_error(request: Request, status: u16, message: &str) {
    let body = serde_json::json!({ "error": message })
        .to_string()
        .into_bytes();
    respond(request, status, "application/json", body);
}

fn read_json(request: &mut Request, limit: usize) -> Result<serde_json::Value, String> {
    let mut bytes = Vec::new();
    request
        .as_reader()
        .take(limit as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|err| format!("failed to read the request: {err}"))?;
    if bytes.len() > limit {
        return Err("The request is too large.".to_string());
    }
    serde_json::from_slice(&bytes).map_err(|_| "The request is not valid JSON.".to_string())
}

fn stored_slice(session: &Arc<Mutex<Session>>, offset: u64, size: u64) -> Result<Vec<u8>, String> {
    let guard = session
        .lock()
        .map_err(|_| "The session is unavailable.".to_string())?;
    if guard.bytes.is_empty() {
        return Err("Open a PE in this window before requesting bytes.".to_string());
    }
    let start = usize::try_from(offset).map_err(|_| "The offset is out of range.".to_string())?;
    let len = usize::try_from(size).map_err(|_| "The length is out of range.".to_string())?;
    let end = start
        .checked_add(len)
        .ok_or_else(|| "The range is out of bounds.".to_string())?;
    guard
        .bytes
        .get(start..end)
        .map(<[u8]>::to_vec)
        .ok_or_else(|| "The range is outside the file.".to_string())
}

fn hex_slice(mut request: Request, session: &Arc<Mutex<Session>>) {
    let body = match read_json(&mut request, 4096) {
        Ok(body) => body,
        Err(message) => return json_error(request, 422, &message),
    };
    let offset = body
        .get("offset")
        .and_then(|value| value.as_u64())
        .unwrap_or(0);
    let length = body
        .get("length")
        .and_then(|value| value.as_u64())
        .unwrap_or(256)
        .clamp(1, HEX_CAP);
    match stored_slice(session, offset, length) {
        Ok(bytes) => {
            let hex = bytes
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<Vec<_>>()
                .join(" ");
            let payload = serde_json::json!({
                "offset": offset,
                "length": bytes.len(),
                "hex": hex,
            });
            respond(
                request,
                200,
                "application/json",
                payload.to_string().into_bytes(),
            );
        }
        Err(message) => json_error(request, 422, &message),
    }
}

fn json_u64(value: Option<&serde_json::Value>) -> Option<u64> {
    let value = value?;
    value
        .as_u64()
        .or_else(|| value.as_str().and_then(|text| text.parse().ok()))
}

fn decode_hex_pairs(text: &str) -> Result<Vec<u8>, String> {
    let compact: String = text
        .chars()
        .filter(|ch| !ch.is_ascii_whitespace())
        .collect();
    if compact.is_empty() {
        return Err("Nothing to disassemble.".to_string());
    }
    if compact.len() % 2 != 0 || !compact.chars().all(|ch| ch.is_ascii_hexdigit()) {
        return Err("The byte list is not hex.".to_string());
    }
    if compact.len() / 2 > usize::try_from(HEX_CAP).unwrap_or(4096) {
        return Err("The selection is longer than 4096 bytes.".to_string());
    }
    hex::decode(&compact).map_err(|_| "The byte list is not hex.".to_string())
}

fn disasm_payload(
    bytes: &[u8],
    offset: u64,
    bitness: u32,
    base_va: u64,
    base_rva: u32,
) -> serde_json::Value {
    if !matches!(bitness, 32 | 64) {
        return serde_json::json!({
            "offset": offset,
            "length": bytes.len(),
            "bitness": bitness,
            "truncated": false,
            "note": "Disassembly is shown only for x86 and x64.",
            "lines": [],
        });
    }
    let window = pe_inspector::pe::triage::disassemble_window(
        bytes,
        base_va,
        base_rva,
        bitness,
        bytes.len().max(1),
    );
    let lines = window
        .lines
        .iter()
        .map(|line| {
            let delta = u64::from(line.rva.saturating_sub(base_rva));
            serde_json::json!({
                "va": format!("{:016x}", base_va.saturating_add(delta)),
                "rva": format!("{:08x}", line.rva),
                "bytes": line.bytes,
                "text": line.text,
            })
        })
        .collect::<Vec<_>>();
    serde_json::json!({
        "offset": offset,
        "length": bytes.len(),
        "bitness": bitness,
        "truncated": window.truncated,
        "note": serde_json::Value::Null,
        "lines": lines,
    })
}

fn disasm_slice(mut request: Request, session: &Arc<Mutex<Session>>) {
    let body = match read_json(&mut request, 16_384) {
        Ok(body) => body,
        Err(message) => return json_error(request, 422, &message),
    };
    let bitness = u32::try_from(json_u64(body.get("bitness")).unwrap_or(0)).unwrap_or(0);
    let base_rva = u32::try_from(json_u64(body.get("rva")).unwrap_or(0)).unwrap_or(u32::MAX);
    let base_va = json_u64(body.get("va")).unwrap_or(u64::from(base_rva));
    let (offset, bytes) = if let Some(hex) = body.get("hex").and_then(|value| value.as_str()) {
        match decode_hex_pairs(hex) {
            Ok(bytes) => (0u64, bytes),
            Err(message) => return json_error(request, 422, &message),
        }
    } else {
        let offset = json_u64(body.get("offset")).unwrap_or(0);
        let length = json_u64(body.get("length"))
            .unwrap_or(256)
            .clamp(1, HEX_CAP);
        match stored_slice(session, offset, length) {
            Ok(bytes) => (offset, bytes),
            Err(message) => return json_error(request, 422, &message),
        }
    };
    let payload = disasm_payload(&bytes, offset, bitness, base_va, base_rva);
    respond(
        request,
        200,
        "application/json",
        payload.to_string().into_bytes(),
    );
}

fn xref_slice(mut request: Request, session: &Arc<Mutex<Session>>) {
    let body = match read_json(&mut request, 4096) {
        Ok(body) => body,
        Err(message) => return json_error(request, 422, &message),
    };
    let rva = u32::try_from(json_u64(body.get("rva")).unwrap_or(0)).unwrap_or(u32::MAX);
    let guard = match session.lock() {
        Ok(guard) => guard,
        Err(_) => return json_error(request, 422, "The session is unavailable."),
    };
    if guard.bytes.is_empty() {
        return json_error(
            request,
            422,
            "Open a PE in this window before requesting bytes.",
        );
    }
    let Some(report) = guard.report.as_ref() else {
        return json_error(
            request,
            422,
            "Open a PE in this window before requesting bytes.",
        );
    };
    let payload = xref_payload(&guard.bytes, report, rva);
    respond(
        request,
        200,
        "application/json",
        payload.to_string().into_bytes(),
    );
}

fn xref_payload(bytes: &[u8], report: &serde_json::Value, rva: u32) -> serde_json::Value {
    let image_base = json_u64(report.pointer("/headers/optional/image_base")).unwrap_or(0);
    let machine = json_u64(report.pointer("/headers/coff/machine")).unwrap_or(0);
    let target = image_base.saturating_add(u64::from(rva));
    let bitness = match machine {
        0x14c => 32u32,
        0x8664 => 64,
        _ => {
            return xref_json(
                rva,
                target,
                false,
                Some("Disassembly is shown only for x86 and x64."),
                Vec::new(),
            );
        }
    };
    let empty = Vec::new();
    let sections = report
        .get("sections")
        .and_then(|value| value.as_array())
        .unwrap_or(&empty);
    let mut sites = Vec::new();
    let mut truncated = false;
    for section in sections {
        if sites.len() >= 32 {
            truncated = true;
            break;
        }
        let execute = section
            .pointer("/permissions/execute")
            .and_then(|value| value.as_bool())
            .unwrap_or(false);
        if !execute {
            continue;
        }
        let raw_size = json_u64(section.get("raw_size")).unwrap_or(0);
        if raw_size == 0 {
            continue;
        }
        let Some(virtual_address) =
            json_u64(section.get("virtual_address")).and_then(|value| u32::try_from(value).ok())
        else {
            continue;
        };
        let raw_offset = json_u64(section.get("raw_offset")).unwrap_or(0);
        let Some(start) = usize::try_from(raw_offset).ok() else {
            continue;
        };
        let Some(len) = usize::try_from(raw_size).ok() else {
            continue;
        };
        let Some(end) = start.checked_add(len) else {
            continue;
        };
        let Some(slice) = bytes.get(start..end) else {
            continue;
        };
        let name = section
            .get("name")
            .and_then(|value| value.as_str())
            .unwrap_or("");
        let section_va = image_base.saturating_add(u64::from(virtual_address));
        let found = pe_inspector::pe::triage::code_uses(
            slice,
            section_va,
            virtual_address,
            bitness,
            target,
            32 - sites.len(),
        );
        if found.truncated {
            truncated = true;
        }
        for site in found.sites {
            let delta = u64::from(site.rva.saturating_sub(virtual_address));
            sites.push(serde_json::json!({
                "section": name,
                "rva": site.rva,
                "file_offset": raw_offset.saturating_add(delta),
                "text": site.text,
            }));
        }
    }
    let note = if sites.is_empty() {
        Some("No executable instruction refers to this import slot.")
    } else {
        None
    };
    xref_json(rva, target, truncated, note, sites)
}

fn xref_json(
    rva: u32,
    va: u64,
    truncated: bool,
    note: Option<&str>,
    sites: Vec<serde_json::Value>,
) -> serde_json::Value {
    serde_json::json!({
        "rva": rva,
        "va": format!("{va:016x}"),
        "truncated": truncated,
        "note": note,
        "sites": sites,
    })
}

fn extract_slice(mut request: Request, session: &Arc<Mutex<Session>>) {
    let body = match read_json(&mut request, 4096) {
        Ok(body) => body,
        Err(message) => return json_error(request, 422, &message),
    };
    let offset = body
        .get("offset")
        .and_then(|value| value.as_u64())
        .unwrap_or(0);
    let size = body
        .get("size")
        .and_then(|value| value.as_u64())
        .unwrap_or(0);
    if size == 0 || size > MAX_BYTES as u64 {
        return json_error(request, 422, "Nothing to extract at that range.");
    }
    let filename = safe_filename(
        body.get("filename")
            .and_then(|value| value.as_str())
            .unwrap_or("extract.bin"),
    );
    match stored_slice(session, offset, size) {
        Ok(bytes) => respond_download(request, bytes, &filename),
        Err(message) => json_error(request, 422, &message),
    }
}

fn reopen(
    mut request: Request,
    session: &Arc<Mutex<Session>>,
) -> Result<(), Box<(Request, String)>> {
    let body = match read_json(&mut request, 8192) {
        Ok(body) => body,
        Err(message) => return Err(Box::new((request, message))),
    };
    let Some(path) = body.get("path").and_then(|value| value.as_str()) else {
        return Err(Box::new((request, "A file path is required.".to_string())));
    };
    let loaded = match load_path(Path::new(path)) {
        Ok(loaded) => loaded,
        Err(err) => return Err(Box::new((request, err.to_string()))),
    };
    let report = loaded.report.clone().unwrap_or(serde_json::Value::Null);
    if let Ok(mut guard) = session.lock() {
        *guard = loaded;
    }
    respond(
        request,
        200,
        "application/json",
        report.to_string().into_bytes(),
    );
    Ok(())
}

fn reputation(mut request: Request) {
    let body = match read_json(&mut request, 8192) {
        Ok(body) => body,
        Err(message) => return json_error(request, 422, &message),
    };
    let sha256 = body
        .get("sha256")
        .and_then(|value| value.as_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    if sha256.len() != 64 || !sha256.chars().all(|char| char.is_ascii_hexdigit()) {
        return json_error(request, 422, "A SHA-256 hex digest is required.");
    }
    let vt_key = body
        .get("vt_key")
        .and_then(|value| value.as_str())
        .unwrap_or("")
        .trim()
        .to_string();
    let mb_key = body
        .get("mb_key")
        .and_then(|value| value.as_str())
        .unwrap_or("")
        .trim()
        .to_string();
    let payload = serde_json::json!({
        "vt": virus_total(&sha256, &vt_key),
        "malwarebazaar": malware_bazaar(&sha256, &mb_key),
    });
    respond(
        request,
        200,
        "application/json",
        payload.to_string().into_bytes(),
    );
}

fn virus_total(sha256: &str, key: &str) -> serde_json::Value {
    if key.is_empty() {
        return serde_json::json!({
            "status": "skipped",
            "detail": "Add a VirusTotal API key. The file is not uploaded."
        });
    }
    let url = format!("https://www.virustotal.com/api/v3/files/{sha256}");
    match ureq::get(&url)
        .set("x-apikey", key)
        .timeout(Duration::from_secs(12))
        .call()
    {
        Ok(response) => vt_body(response.status(), &read_ureq(response)),
        Err(ureq::Error::Status(code, response)) => vt_body(code, &read_ureq(response)),
        Err(_) => serde_json::json!({
            "status": "error",
            "detail": "VirusTotal could not be reached."
        }),
    }
}

fn vt_body(status: u16, body: &str) -> serde_json::Value {
    if status == 404 {
        return serde_json::json!({
            "status": "missing",
            "detail": "VirusTotal has no report for this hash."
        });
    }
    if status == 401 || status == 403 {
        return serde_json::json!({
            "status": "error",
            "detail": "VirusTotal rejected the API key."
        });
    }
    let Ok(value) = serde_json::from_str::<serde_json::Value>(body) else {
        return serde_json::json!({
            "status": "error",
            "detail": "VirusTotal returned an unexpected response."
        });
    };
    let stats = &value["data"]["attributes"]["last_analysis_stats"];
    if !stats.is_object() {
        return serde_json::json!({
            "status": "error",
            "detail": "VirusTotal returned no analysis stats."
        });
    }
    serde_json::json!({
        "status": "found",
        "malicious": stats["malicious"].as_u64().unwrap_or(0),
        "suspicious": stats["suspicious"].as_u64().unwrap_or(0),
        "undetected": stats["undetected"].as_u64().unwrap_or(0),
        "harmless": stats["harmless"].as_u64().unwrap_or(0),
        "type": value["data"]["attributes"]["type_description"].as_str().unwrap_or(""),
        "name": value["data"]["attributes"]["meaningful_name"].as_str().unwrap_or(""),
    })
}

fn malware_bazaar(sha256: &str, key: &str) -> serde_json::Value {
    if key.is_empty() {
        return serde_json::json!({
            "status": "skipped",
            "detail": "Add a MalwareBazaar Auth-Key to query it. Optional."
        });
    }
    let response = ureq::post("https://mb-api.abuse.ch/api/v1/")
        .set("Auth-Key", key)
        .timeout(Duration::from_secs(12))
        .send_form(&[("query", "get_info"), ("hash", sha256)]);
    match response {
        Ok(response) => mb_body(&read_ureq(response)),
        Err(ureq::Error::Status(401 | 403, _)) => serde_json::json!({
            "status": "error",
            "detail": "MalwareBazaar rejected the Auth-Key."
        }),
        Err(_) => serde_json::json!({
            "status": "error",
            "detail": "MalwareBazaar could not be reached."
        }),
    }
}

fn mb_body(body: &str) -> serde_json::Value {
    let Ok(value) = serde_json::from_str::<serde_json::Value>(body) else {
        return serde_json::json!({
            "status": "error",
            "detail": "MalwareBazaar returned an unexpected response."
        });
    };
    match value["query_status"].as_str() {
        Some("ok") => {
            let row = &value["data"][0];
            serde_json::json!({
                "status": "found",
                "signature": row["signature"].as_str().unwrap_or(""),
                "file_type": row["file_type"].as_str().unwrap_or(""),
                "tags": row["tags"].as_array().cloned().unwrap_or_default(),
            })
        }
        Some("hash_not_found") => serde_json::json!({
            "status": "missing",
            "detail": "MalwareBazaar has no report for this hash."
        }),
        _ => serde_json::json!({
            "status": "error",
            "detail": "MalwareBazaar did not return a sample."
        }),
    }
}

fn read_ureq(response: ureq::Response) -> String {
    response.into_string().unwrap_or_default()
}

fn safe_filename(name: &str) -> String {
    let base = name.rsplit(['\\', '/']).next().unwrap_or("extract.bin");
    let clean: String = base
        .chars()
        .filter(|char| char.is_ascii_alphanumeric() || matches!(char, '.' | '_' | '-'))
        .take(80)
        .collect();
    if clean.is_empty() {
        "extract.bin".to_string()
    } else {
        clean
    }
}

fn inspect_upload(
    mut request: Request,
    session: &Arc<Mutex<Session>>,
) -> Result<(), Box<(Request, String)>> {
    let name = request
        .headers()
        .iter()
        .find(|header| header.field.equiv("x-file-name"))
        .map(|header| decode_percent(header.value.as_str()))
        .filter(|name| !name.is_empty())
        .unwrap_or_else(|| "sample.bin".to_string());
    let announced = request.body_length().unwrap_or(0);
    if announced > MAX_BYTES {
        return Err(Box::new((request, file_too_large())));
    }
    let mut bytes = Vec::new();
    if let Err(err) = request
        .as_reader()
        .take(MAX_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
    {
        return Err(Box::new((
            request,
            format!("failed to read the file: {err}"),
        )));
    }
    if bytes.len() > MAX_BYTES {
        return Err(Box::new((request, file_too_large())));
    }
    match analyze_bytes(&bytes, name) {
        Ok(report) => {
            if let Ok(mut guard) = session.lock() {
                guard.report = Some(report.clone());
                guard.bytes = bytes;
            }
            let body = report.to_string().into_bytes();
            respond(request, 200, "application/json", body);
            Ok(())
        }
        Err(err) => Err(Box::new((request, err.to_string()))),
    }
}

fn static_file(root: &Path, url_path: &str) -> Option<(Vec<u8>, &'static str)> {
    let relative = url_path.trim_start_matches('/');
    let relative = if relative.is_empty() {
        "index.html"
    } else {
        relative
    };
    if relative.split(['/', '\\']).any(|part| part == "..") {
        return None;
    }
    let decoded = decode_percent(relative);
    let mut path = root.join(&decoded);
    if path.is_dir() {
        path.push("index.html");
    }
    if !path.is_file() {
        let html = root.join(format!("{decoded}.html"));
        if html.is_file() {
            path = html;
        }
    }
    let bytes = fs::read(&path).ok()?;
    Some((bytes, content_type(&path)))
}

fn content_type(path: &Path) -> &'static str {
    match path.extension().and_then(|ext| ext.to_str()) {
        Some("html") => "text/html; charset=utf-8",
        Some("js" | "mjs") => "text/javascript; charset=utf-8",
        Some("css") => "text/css; charset=utf-8",
        Some("json") => "application/json",
        Some("svg") => "image/svg+xml",
        Some("png") => "image/png",
        Some("jpg" | "jpeg") => "image/jpeg",
        Some("webp") => "image/webp",
        Some("ico") => "image/x-icon",
        Some("woff2") => "font/woff2",
        Some("txt" | "map") => "text/plain; charset=utf-8",
        _ => "application/octet-stream",
    }
}

fn decode_percent(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' && index + 2 < bytes.len() {
            let hex = std::str::from_utf8(&bytes[index + 1..index + 3]).unwrap_or("");
            if let Ok(value) = u8::from_str_radix(hex, 16) {
                out.push(value);
                index += 3;
                continue;
            }
        }
        out.push(bytes[index]);
        index += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn respond_download(request: Request, body: Vec<u8>, filename: &str) {
    let content_type =
        Header::from_bytes(b"Content-Type", b"application/octet-stream").expect("content type");
    let cache = Header::from_bytes(b"Cache-Control", b"no-store").expect("cache");
    let disposition = format!("attachment; filename=\"{filename}\"");
    let disposition =
        Header::from_bytes(b"Content-Disposition", disposition.as_bytes()).expect("disposition");
    let response = Response::from_data(body)
        .with_status_code(StatusCode(200))
        .with_header(content_type)
        .with_header(cache)
        .with_header(disposition);
    let _ = request.respond(response);
}

fn respond(request: Request, status: u16, content_type: &str, body: Vec<u8>) {
    let content_type =
        Header::from_bytes(b"Content-Type", content_type.as_bytes()).expect("content type");
    let cache = Header::from_bytes(b"Cache-Control", b"no-store").expect("cache");
    let response = Response::from_data(body)
        .with_status_code(StatusCode(status))
        .with_header(content_type)
        .with_header(cache);
    let _ = request.respond(response);
}

#[cfg(test)]
mod tests {
    use super::{MAX_BYTES, MAX_STRINGS, decode_hex_pairs, file_too_large};

    #[test]
    fn window_file_cap_is_256_mb_and_strings_stop_at_fifty_thousand() {
        assert_eq!(MAX_BYTES, 256 * 1024 * 1024);
        assert_eq!(file_too_large(), "The file is larger than 256 MB.");
        assert_eq!(MAX_STRINGS, 50_000);
    }

    #[test]
    fn hex_pairs_decode_spaced_bytes_and_reject_junk() {
        assert_eq!(decode_hex_pairs("90 90").unwrap(), vec![0x90, 0x90]);
        assert!(decode_hex_pairs("abc").is_err());
        assert!(decode_hex_pairs("").is_err());
        assert!(decode_hex_pairs(&"00".repeat(4097)).is_err());
    }
}
