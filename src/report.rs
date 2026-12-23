use crate::{
    appimage::App,
    binary_scan::Scan,
    capture::{Connection, Data},
};
use anyhow::{Context, Result, bail};
use base64::{Engine, engine::general_purpose::STANDARD};
use pingly::{
    h2::{AkamaiFingerprint, Frame, Http2Fingerprint, Http2Parser},
    tls::{ClientHello, ClientHelloBuffer},
};
use serde_json::{Map, Value, json};
#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, chown};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::Path,
};
use uuid::Uuid;

#[cfg(unix)]
const PLATFORM: &str = "linux-x64";
#[cfg(windows)]
const PLATFORM: &str = "win-x64";
const RANDOM: &str = "<random>";
const MACHINE: &str = "<depends on machine>";

fn super_properties(headers: &[(String, String)]) -> Option<Value> {
    let value = &headers.iter().find(|(k, _)| k == "x-super-properties")?.1;
    serde_json::from_slice(&STANDARD.decode(value).ok()?).ok()
}

pub fn launch_signatures(data: &Data) -> Vec<u128> {
    data.requests
        .iter()
        .filter_map(|r| super_properties(&r.headers))
        .filter_map(|p| Uuid::parse_str(p["launch_signature"].as_str()?).ok())
        .map(|u| u.as_u128())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

fn mask_properties(properties: &Value) -> Value {
    let mut out = properties.clone();
    let Some(map) = out.as_object_mut() else {
        return out;
    };
    for (key, value) in map.iter_mut() {
        match key.as_str() {
            "client_launch_id" | "launch_signature" | "client_heartbeat_session_id" => {
                *value = json!(RANDOM)
            }
            "os_version" | "distro" | "window_manager" | "display_server" => {
                *value = json!(MACHINE)
            }
            _ => {}
        }
    }
    out
}

fn mask_header(name: &str, value: &str) -> String {
    match name.to_ascii_lowercase().as_str() {
        "authorization" => "<token>".into(),
        "x-fingerprint" => "<fingerprint>".into(),
        "x-super-properties" => "<base64 of super_properties.json>".into(),
        "sec-websocket-key" => RANDOM.into(),
        "x-discord-timezone" => MACHINE.into(),
        "content-length" => "<body size>".into(),
        _ => value.into(),
    }
}

fn parse_hello(bytes: &[u8]) -> Result<ClientHello> {
    let mut buffer = ClientHelloBuffer::new();
    buffer.extend(bytes);
    Ok(buffer.parse()?)
}

// hides the values that are random on each connection
fn mask_random(value: &mut Value) {
    match value {
        Value::Object(map) => {
            for (key, v) in map.iter_mut() {
                match key.as_str() {
                    "client_random" | "session_id" => *v = json!(RANDOM),
                    "key_share" => {
                        for share in v["data"].as_array_mut().into_iter().flatten() {
                            share["value"] = json!(RANDOM);
                        }
                    }
                    "pre_shared_key" => *v = json!(RANDOM),
                    _ => mask_random(v),
                }
            }
        }
        Value::Array(items) => items.iter_mut().for_each(mask_random),
        _ => {}
    }
}

fn tls_fingerprint(connections: &[&Connection]) -> Result<Value> {
    let mut first: Option<ClientHello> = None;
    let mut resumed = None;
    let mut ja3 = BTreeSet::new();
    for connection in connections {
        let hello = parse_hello(&connection.client_hello)?;
        // extension 41: TLS session resumption
        if hello
            .ja3()
            .raw
            .split(',')
            .nth(2)
            .is_some_and(|e| e.split('-').any(|id| id == "41"))
        {
            resumed = Some(hello.ja4().fingerprint);
            continue;
        }
        ja3.insert(hello.ja3().hash.to_string());
        first.get_or_insert(hello);
    }
    let hello = first.context("no full TLS handshake")?;
    let mut details = serde_json::to_value(&hello)?;
    mask_random(&mut details);
    // order changes on each connection, sorted to compare builds
    if let Some(list) = details["extensions"].as_array_mut() {
        let id = |e: &Value| {
            e.as_object()
                .and_then(|m| m.values().next()?["value"].as_u64())
        };
        list.sort_by_key(id);
    }
    Ok(json!({
        "ja4": hello.ja4().fingerprint,
        "ja4_raw": hello.ja4().raw,
        "ja4_when_session_resumed": resumed,
        "ja3_example": hello.ja3().raw,
        "ja3_hash_example": hello.ja3().hash,
        "connections_seen": connections.len(),
        "different_ja3_seen": ja3.len(),
        "client_hello_with_sorted_extensions": details,
    }))
}

fn frames(connection: &Connection) -> Result<Vec<Frame>> {
    let mut out = Vec::new();
    Http2Parser::new().push_into(&connection.http2, &mut out)?;
    Ok(out)
}

fn http2_fingerprint(frames: &[Frame]) -> Result<Value> {
    // like the pingly site: up to the first request
    let first = frames
        .iter()
        .position(|f| matches!(f, Frame::Headers(_)))
        .context("no HTTP/2 headers")?;
    let frames = &frames[..=first];
    let akamai = AkamaiFingerprint::from_frames(frames).context("no HTTP/2 frames")?;
    let h2 = Http2Fingerprint::from_frames(frames).context("no HTTP/2 headers")?;
    Ok(json!({
        "akamai": akamai.fingerprint,
        "akamai_hash": akamai.hash,
        "h2_text": h2.h2_text,
        "h2_text_hash": h2.h2_text_hash,
        "opening_frames": &frames[..first],
    }))
}

fn rest_requests(data: &Data) -> Result<Vec<Value>> {
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    for connection in data
        .connections
        .iter()
        .filter(|c| c.alpn.as_deref() == Some("h2"))
    {
        for frame in frames(connection)? {
            let Frame::Headers(headers) = frame else {
                continue;
            };
            let text = |b: &[u8]| String::from_utf8_lossy(b).into_owned();
            let get = |name: &str| {
                headers
                    .header_value(name.as_bytes())
                    .map(text)
                    .unwrap_or_default()
            };
            let (method, path) = (get(":method"), get(":path"));
            if !seen.insert(format!("{method} {} {path}", connection.host)) {
                continue;
            }
            let body = data
                .requests
                .iter()
                .find(|r| r.host == connection.host && r.method == method && r.path == path)
                .map(|r| r.body.as_str())
                .filter(|b| {
                    !b.is_empty() && !path.ends_with("/science") && !path.ends_with("/metrics/v2")
                });
            let list: Vec<Value> = headers
                .headers
                .iter()
                .map(|h| (text(&h.name), text(&h.value)))
                .map(|(k, v)| json!([k, mask_header(&k, &v)]))
                .collect();
            out.push(json!({
                "method": method,
                "host": connection.host,
                "path": path,
                "headers_in_order": list,
                "body": body.map(|b| serde_json::from_str(b).unwrap_or_else(|_| json!(b))),
            }));
        }
    }
    Ok(out)
}

fn mask_message(message: &Value) -> Value {
    let mut out = message.clone();
    if !out["d"]["token"].is_null() {
        out["d"]["token"] = json!("<token>");
    }
    if out["d"]["properties"].is_object() {
        out["d"]["properties"] = mask_properties(&message["d"]["properties"]);
    }
    for key in ["encoded_public_key", "nonce", "proof"] {
        if out.get(key).is_some() {
            out[key] = json!(RANDOM);
        }
    }
    out
}

pub struct SignatureMask {
    mask: u128,
    positions: Vec<u32>,
}

// real signatures must respect the mask read in the binary
pub fn check_mask(masks: &BTreeMap<u128, Vec<u32>>, signatures: &[u128]) -> Result<SignatureMask> {
    if signatures.is_empty() {
        bail!("Phoenix sent no launch signature");
    }
    let valid: Vec<_> = masks
        .iter()
        .filter(|(mask, _)| signatures.iter().all(|s| s & **mask == 0))
        .collect();
    match valid.as_slice() {
        [(mask, positions)] => Ok(SignatureMask {
            mask: **mask,
            positions: positions.to_vec(),
        }),
        _ => bail!(
            "launch signature mask: {} table(s) in the binary, {} valid: the Phoenix code has changed",
            masks.len(),
            valid.len()
        ),
    }
}

impl SignatureMask {
    fn hex(&self) -> String {
        format!("0x{:032x}", self.mask)
    }

    fn report(&self) -> Value {
        json!({
            "mask": self.hex(),
            "zero_bit_positions_from_left": self.positions,
            "source": "read in the binary, checked with a real launch",
        })
    }
}

fn versions_in(user_agent: &str) -> Map<String, Value> {
    user_agent
        .split(' ')
        .filter_map(|part| part.split_once('/'))
        .filter(|(k, _)| ["discord", "Chrome", "Electron"].contains(k))
        .map(|(k, v)| (format!("{}_version", k.to_lowercase()), json!(v)))
        .collect()
}

pub fn write(
    output: &Path,
    app: &App,
    scan: &Scan,
    data: &Data,
    signature: &SignatureMask,
) -> Result<String> {
    let identify = data.identify().context("no identify")?;
    let properties = &identify["d"]["properties"];
    let user_agent = properties["browser_user_agent"].as_str().unwrap_or("");
    let number = |key: &str| {
        properties[key]
            .as_u64()
            .with_context(|| format!("{key} missing"))
    };
    let client = number("client_build_number")?;
    let native = properties["native_build_number"].as_u64();
    let version = properties["client_version"]
        .as_str()
        .context("client_version missing")?;

    let commit = scan
        .package_versions
        .first()
        .and_then(|v| v.rsplit_once(".g"))
        .map(|(_, c)| c.to_string());
    let channel = std::env::var("PHOENIX_CHANNEL")
        .ok()
        .filter(|v| !v.is_empty());
    let host_version = std::env::var("PHOENIX_HOST_VERSION")
        .ok()
        .filter(|v| !v.is_empty());
    let mut build = json!({
        "appimage_file": app.file_name,
        "appimage_sha256": app.sha256,
        "package_versions_in_binary": scan.package_versions,
        "channel": channel.as_deref().or(properties["release_channel"].as_str()),
        "host_version": host_version,
        "client_version": version,
        "client_build_number": client,
        "native_build_number": native,
        "package_commit": commit,
        "capabilities": identify["d"]["capabilities"],
        "release_channel": properties["release_channel"],
        "design_id": properties["design_id"],
        "user_agent": user_agent,
    });
    build["launch_signature_mask"] = json!(signature.hex());
    build
        .as_object_mut()
        .unwrap()
        .extend(versions_in(user_agent));

    let props = |path: &str| {
        data.requests
            .iter()
            .filter(|r| r.path.split('?').next() == Some(path))
            .find_map(|r| super_properties(&r.headers))
            .map(|p| mask_properties(&p))
    };
    let by_host = |host: &str| -> Vec<&Connection> {
        data.connections.iter().filter(|c| c.host == host).collect()
    };
    let rest = by_host("discord.com");
    let rest_h2 = rest
        .iter()
        .find(|c| !c.http2.is_empty())
        .context("no REST connection")?;
    let websockets: Vec<Value> = data
        .websockets
        .iter()
        .map(|w| {
            let (first, headers) = w.request_lines.split_first().unwrap();
            let headers: Vec<Value> = headers
                .iter()
                .filter_map(|l| l.split_once(": "))
                .map(|(k, v)| json!([k, mask_header(k, v)]))
                .collect();
            json!({"host": w.host, "request_line": first, "headers_in_order": headers})
        })
        .collect();
    let after: Vec<Value> = data
        .gateway()
        .unwrap()
        .messages
        .iter()
        .filter(|m| m["op"] != 2)
        .map(mask_message)
        .collect();
    let qr: Vec<Value> = data
        .websockets
        .iter()
        .filter(|w| w.host.starts_with("remote-auth"))
        .flat_map(|w| w.messages.iter().map(mask_message))
        .collect();

    let parts: Vec<(&str, Value)> = vec![
        ("build_info", build.clone()),
        ("launch_signature", signature.report()),
        (
            "super_properties",
            json!({
                "signed_out": props("/api/v9/experiments"),
                "signed_in": props("/api/v9/users/@me"),
            }),
        ),
        ("gateway_identify", mask_message(identify)),
        ("gateway_messages_after_identify", json!(after)),
        ("qr_login_messages", json!(qr)),
        ("websocket_handshakes", json!(websockets)),
        (
            "tls_fingerprints",
            json!({
                "rest": tls_fingerprint(&rest)?,
                "gateway_websocket": tls_fingerprint(&by_host("gateway.discord.gg"))?,
                "qr_login_websocket": tls_fingerprint(&by_host("remote-auth-gateway.discord.gg"))?,
            }),
        ),
        ("http2_fingerprint", http2_fingerprint(&frames(rest_h2)?)?),
        ("rest_requests", json!(rest_requests(data)?)),
        ("rust_libraries", json!(scan.rust_libraries)),
    ];

    let prefix = channel.map_or(PLATFORM.into(), |c| format!("{PLATFORM}_{c}"));
    let name = match (native, &commit) {
        (Some(n), _) => format!("{prefix}_v{version}_client-{client}_native-{n}"),
        (None, Some(c)) => format!("{prefix}_v{version}_client-{client}_g{c}"),
        (None, None) => format!("{prefix}_v{version}_client-{client}"),
    };
    let dir = output.join(&name);
    fs::create_dir_all(&dir)?;
    let save = |path: &Path, value: &Value| -> Result<()> {
        Ok(fs::write(
            path,
            serde_json::to_string_pretty(value)? + "\n",
        )?)
    };
    for (key, value) in &parts {
        save(&dir.join(format!("{key}.json")), value)?;
    }
    let all: Map<String, Value> = parts.into_iter().map(|(k, v)| (k.to_string(), v)).collect();
    save(&dir.join("all.json"), &Value::Object(all))?;

    let index_path = output.join("index.json");
    let mut index: Map<String, Value> = fs::read_to_string(&index_path)
        .ok()
        .map(|t| serde_json::from_str(&t))
        .transpose()?
        .unwrap_or_default();
    index.insert(name.clone(), build);
    save(&index_path, &Value::Object(index))?;

    // root in the container, gives the files back to the folder owner
    #[cfg(unix)]
    let owner = fs::metadata(output)?;
    #[cfg(unix)]
    let files = fs::read_dir(&dir)?.filter_map(|f| Some(f.ok()?.path()));
    #[cfg(unix)]
    for path in files.chain([dir.clone(), index_path]) {
        chown(path, Some(owner.uid()), Some(owner.gid()))?;
    }
    Ok(name)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keeps_only_the_mask_that_real_signatures_respect() {
        let masks = BTreeMap::from([(0xf0, vec![120]), (0x0f, vec![124])]);
        assert_eq!(check_mask(&masks, &[0x0f]).unwrap().mask, 0xf0);
        assert!(check_mask(&masks, &[0xff]).is_err());
        assert!(check_mask(&masks, &[0]).is_err());
        assert!(check_mask(&masks, &[]).is_err());
    }

    #[test]
    fn hides_random_and_machine_values() {
        let masked =
            mask_properties(&json!({"launch_signature": "x", "distro": "Arch", "design_id": 4}));
        assert_eq!(
            masked,
            json!({"launch_signature": RANDOM, "distro": MACHINE, "design_id": 4})
        );
    }
}
