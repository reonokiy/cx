use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};

use anyhow::{Context, bail};
use cx_protocol::{ClientFileFormat, ClientFileRoot, ClientFileSpec, ClientLaunchSpec};

/// Verify `dir` is a regular directory owned by the current user, creating it `0700` if needed.
pub(crate) fn verify_private_owned_dir(dir: &Path) -> anyhow::Result<()> {
    fs::create_dir_all(dir)
        .with_context(|| format!("failed to create private directory `{}`", dir.display()))?;
    let meta = fs::symlink_metadata(dir)
        .with_context(|| format!("failed to inspect directory `{}`", dir.display()))?;
    if meta.is_symlink() || !meta.is_dir() {
        bail!("path `{}` is not a regular directory", dir.display());
    }
    let current_uid = nix::unistd::getuid().as_raw();
    if meta.uid() != current_uid {
        bail!(
            "directory `{}` is owned by uid {}, expected {current_uid}",
            dir.display(),
            meta.uid()
        );
    }
    fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
        .with_context(|| format!("failed to set mode 0700 on `{}`", dir.display()))?;
    Ok(())
}

/// Atomically write `content` to `path` with strict Unix file `mode` via a sibling temp file.
pub(crate) fn write_private_file_with_mode_atomic(
    path: &Path,
    content: &[u8],
    mode: u32,
) -> anyhow::Result<()> {
    let parent = path
        .parent()
        .ok_or_else(|| anyhow::anyhow!("missing parent for `{}`", path.display()))?;
    let tmp_name = format!(
        ".{}.tmp.{}",
        path.file_name().and_then(|n| n.to_str()).unwrap_or("tmp"),
        std::process::id()
    );
    let tmp_path = parent.join(tmp_name);
    let mut f = OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .mode(mode)
        .open(&tmp_path)
        .with_context(|| format!("failed to open `{}` for writing", tmp_path.display()))?;
    f.write_all(content)?;
    f.sync_all()?;
    drop(f);
    fs::set_permissions(&tmp_path, fs::Permissions::from_mode(mode))?;
    fs::rename(&tmp_path, path).with_context(|| {
        format!(
            "failed to move `{}` into `{}`",
            tmp_path.display(),
            path.display()
        )
    })?;
    Ok(())
}

pub(crate) fn write_private_file_atomic(path: &Path, content: &[u8]) -> anyhow::Result<()> {
    write_private_file_with_mode_atomic(path, content, 0o600)
}

/// Advisory `flock(2)` guard automatically unlocked on drop.
pub(crate) struct FlockGuard {
    file: File,
}

impl FlockGuard {
    pub(crate) fn lock_blocking(path: &Path) -> anyhow::Result<Self> {
        let file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .mode(0o600)
            .open(path)
            .with_context(|| format!("failed to open lock file `{}`", path.display()))?;
        let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) };
        if rc != 0 {
            return Err(std::io::Error::last_os_error())
                .with_context(|| format!("failed to acquire flock on `{}`", path.display()));
        }
        Ok(Self { file })
    }

    pub(crate) fn try_lock_nonblocking(path: &Path) -> anyhow::Result<Option<Self>> {
        let file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .mode(0o600)
            .open(path)
            .with_context(|| format!("failed to open lock file `{}`", path.display()))?;
        let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        if rc != 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::WouldBlock {
                return Ok(None);
            }
            return Err(err).with_context(|| format!("flock failed on `{}`", path.display()));
        }
        Ok(Some(Self { file }))
    }
}

impl Drop for FlockGuard {
    fn drop(&mut self) {
        let _ = unsafe { libc::flock(self.file.as_raw_fd(), libc::LOCK_UN) };
    }
}

pub fn validate_safe_rel_path(rel_path: &str) -> anyhow::Result<&Path> {
    if rel_path.is_empty()
        || rel_path.len() > 256
        || rel_path.bytes().any(|b| b.is_ascii_control())
        || rel_path.starts_with('/')
        || rel_path.starts_with('\\')
        || rel_path.starts_with('~')
        || rel_path.ends_with('/')
        || rel_path.ends_with('\\')
        || rel_path.contains('\\')
        || rel_path.contains(':')
    {
        bail!("refusing unsafe client relative path `{rel_path}`");
    }
    let p = Path::new(rel_path);
    let mut count = 0usize;
    for comp in p.components() {
        match comp {
            Component::Normal(seg) => {
                let s = seg
                    .to_str()
                    .ok_or_else(|| anyhow::anyhow!("non-UTF-8 path component in `{rel_path}`"))?;
                if s.is_empty() || s == "." || s == ".." {
                    bail!("refusing unsafe path segment `{s}` in `{rel_path}`");
                }
                count += 1;
            }
            _ => bail!("refusing non-normal path component in `{rel_path}`"),
        }
    }
    if count == 0 {
        bail!("client relative path `{rel_path}` is empty");
    }
    Ok(p)
}

fn resolve_root_dir(root: ClientFileRoot) -> anyhow::Result<PathBuf> {
    match root {
        ClientFileRoot::XdgData => {
            if let Some(v) = std::env::var_os("XDG_DATA_HOME").filter(|v| !v.is_empty()) {
                return Ok(PathBuf::from(v));
            }
            let home =
                dirs::home_dir().ok_or_else(|| anyhow::anyhow!("cannot determine HOME directory"))?;
            Ok(home.join(".local/share"))
        }
        ClientFileRoot::XdgConfig => {
            if let Some(v) = std::env::var_os("XDG_CONFIG_HOME").filter(|v| !v.is_empty()) {
                return Ok(PathBuf::from(v));
            }
            let home =
                dirs::home_dir().ok_or_else(|| anyhow::anyhow!("cannot determine HOME directory"))?;
            Ok(home.join(".config"))
        }
    }
}

fn ensure_safe_parent_dirs(root_dir: &Path, rel: &Path) -> anyhow::Result<PathBuf> {
    let current_uid = nix::unistd::getuid().as_raw();
    match fs::symlink_metadata(root_dir) {
        Ok(meta) => {
            if meta.is_symlink() || !meta.is_dir() {
                bail!("root path `{}` is not a regular directory", root_dir.display());
            }
            if meta.uid() != current_uid {
                bail!(
                    "root directory `{}` is owned by uid {}, expected {current_uid}",
                    root_dir.display(),
                    meta.uid()
                );
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            fs::create_dir_all(root_dir).with_context(|| {
                format!("failed to create root directory `{}`", root_dir.display())
            })?;
            fs::set_permissions(root_dir, fs::Permissions::from_mode(0o700))?;
        }
        Err(e) => {
            return Err(e)
                .with_context(|| format!("failed to inspect `{}`", root_dir.display()));
        }
    }

    let mut cur = root_dir.to_path_buf();
    if let Some(parent_rel) = rel.parent() {
        for comp in parent_rel.components() {
            if let Component::Normal(seg) = comp {
                cur.push(seg);
                match fs::symlink_metadata(&cur) {
                    Ok(meta) => {
                        if meta.is_symlink() || !meta.is_dir() {
                            bail!("parent path `{}` is not a regular directory", cur.display());
                        }
                        if meta.uid() != current_uid {
                            bail!(
                                "directory `{}` is owned by uid {}, expected {current_uid}",
                                cur.display(),
                                meta.uid()
                            );
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                        fs::create_dir(&cur).with_context(|| {
                            format!("failed to create directory `{}`", cur.display())
                        })?;
                        fs::set_permissions(&cur, fs::Permissions::from_mode(0o700))?;
                    }
                    Err(e) => {
                        return Err(e)
                            .with_context(|| format!("failed to inspect `{}`", cur.display()));
                    }
                }
            }
        }
    }

    let file_name = rel
        .file_name()
        .ok_or_else(|| anyhow::anyhow!("missing filename in `{}`", rel.display()))?;
    let target = cur.join(file_name);
    if let Ok(meta) = fs::symlink_metadata(&target)
        && (meta.is_symlink() || !meta.is_file())
    {
        bail!(
            "refusing to write non-regular file or symlink `{}`",
            target.display()
        );
    }
    Ok(target)
}

fn lock_and_backup_paths(target: &Path) -> anyhow::Result<(PathBuf, PathBuf)> {
    let parent = target
        .parent()
        .ok_or_else(|| anyhow::anyhow!("missing parent for `{}`", target.display()))?;
    let fname = target
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| anyhow::anyhow!("invalid target filename `{}`", target.display()))?;
    let lock_path = parent.join(format!(".{fname}.cx.lock"));
    let bak_path = parent.join(format!("{fname}.pre-cx.bak"));
    Ok((lock_path, bak_path))
}

fn write_backup_once_if_absent(bak_path: &Path, raw: &[u8]) -> anyhow::Result<()> {
    match fs::symlink_metadata(bak_path) {
        Ok(_) => return Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => {
            return Err(e)
                .with_context(|| format!("failed to check backup `{}`", bak_path.display()));
        }
    }
    write_private_file_atomic(bak_path, raw)
}

fn json_get_at_path<'a>(
    val: &'a serde_json::Value,
    key_path: &[String],
) -> Option<&'a serde_json::Value> {
    let mut cur = val;
    for seg in key_path {
        cur = cur.as_object()?.get(seg)?;
    }
    Some(cur)
}

fn json_has_any_string_with_prefix(val: &serde_json::Value, prefix: &str) -> bool {
    if prefix.is_empty() {
        return false;
    }
    match val {
        serde_json::Value::String(s) => s.starts_with(prefix),
        serde_json::Value::Array(arr) => {
            arr.iter().any(|item| json_has_any_string_with_prefix(item, prefix))
        }
        serde_json::Value::Object(map) => {
            map.values().any(|v| json_has_any_string_with_prefix(v, prefix))
        }
        _ => false,
    }
}

fn json_has_any_non_empty_string(val: &serde_json::Value) -> bool {
    match val {
        serde_json::Value::String(s) => !s.is_empty(),
        serde_json::Value::Array(arr) => arr.iter().any(json_has_any_non_empty_string),
        serde_json::Value::Object(map) => map.values().any(json_has_any_non_empty_string),
        _ => false,
    }
}

fn leaf_needs_backup(existing_leaf: &serde_json::Value, vk_prefix: &str) -> bool {
    if !json_has_any_non_empty_string(existing_leaf) {
        return false;
    }
    if !vk_prefix.is_empty() && json_has_any_string_with_prefix(existing_leaf, vk_prefix) {
        return false;
    }
    true
}

fn json_set_at_path(
    root: &mut serde_json::Map<String, serde_json::Value>,
    key_path: &[String],
    value: serde_json::Value,
) -> anyhow::Result<()> {
    let Some((last, parents)) = key_path.split_last() else {
        bail!("client file key_path must be non-empty");
    };
    let mut cur = root;
    for seg in parents {
        let entry = cur
            .entry(seg.clone())
            .or_insert_with(|| serde_json::Value::Object(serde_json::Map::new()));
        if !entry.is_object() {
            *entry = serde_json::Value::Object(serde_json::Map::new());
        }
        cur = entry
            .as_object_mut()
            .expect("guaranteed object after normalization");
    }
    cur.insert(last.clone(), value);
    Ok(())
}

fn json_remove_at_path(
    root: &mut serde_json::Map<String, serde_json::Value>,
    key_path: &[String],
) {
    let Some((last, parents)) = key_path.split_last() else {
        return;
    };
    let mut cur = root;
    for seg in parents {
        let Some(next) = cur.get_mut(seg).and_then(serde_json::Value::as_object_mut) else {
            return;
        };
        cur = next;
    }
    cur.remove(last);
}

fn apply_spec_locked(
    spec: &ClientFileSpec,
    target: &Path,
    bak_path: &Path,
) -> anyhow::Result<Option<serde_json::Value>> {
    match spec.format {
        ClientFileFormat::JsonMerge => {}
    }

    let orig_bytes_opt = match fs::read(target) {
        Ok(b) => Some(b),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => return Err(e).with_context(|| format!("failed to read `{}`", target.display())),
    };

    let mut root_map = match orig_bytes_opt.as_ref() {
        None => serde_json::Map::new(),
        Some(raw) => match serde_json::from_slice::<serde_json::Value>(raw) {
            Ok(serde_json::Value::Object(map)) => map,
            _ => {
                if !raw.is_empty() {
                    write_backup_once_if_absent(bak_path, raw)?;
                }
                serde_json::Map::new()
            }
        },
    };

    let doc_view = serde_json::Value::Object(root_map.clone());
    let prior_leaf = json_get_at_path(&doc_view, &spec.key_path).cloned();
    if let (Some(raw), Some(existing_leaf)) = (orig_bytes_opt.as_ref(), prior_leaf.as_ref())
        && leaf_needs_backup(existing_leaf, &spec.virtual_key_prefix)
    {
        write_backup_once_if_absent(bak_path, raw)?;
    }

    if let Some(serde_json::Value::Object(def_map)) = &spec.defaults {
        for (k, v) in def_map {
            root_map.entry(k.clone()).or_insert_with(|| v.clone());
        }
    }
    json_set_at_path(&mut root_map, &spec.key_path, spec.value.clone())?;

    let mut out = serde_json::to_vec_pretty(&serde_json::Value::Object(root_map))?;
    out.push(b'\n');
    if orig_bytes_opt.as_deref() != Some(out.as_slice()) {
        write_private_file_atomic(target, &out)?;
    }
    Ok(prior_leaf)
}

fn prepare_target_with_lock(
    spec: &ClientFileSpec,
) -> anyhow::Result<(PathBuf, PathBuf, FlockGuard)> {
    let rel = validate_safe_rel_path(&spec.rel_path)?;
    let root_dir = resolve_root_dir(spec.root)?;
    let target = ensure_safe_parent_dirs(&root_dir, rel)?;
    let (lock_path, bak_path) = lock_and_backup_paths(&target)?;
    let guard = FlockGuard::lock_blocking(&lock_path)?;
    Ok((target, bak_path, guard))
}

/// Merge declarative client configuration/credential files (`[[files]]`) atomically with `0600` mode.
pub fn sync_client_files(files: &[ClientFileSpec]) -> anyhow::Result<()> {
    for spec in files {
        let (target, bak_path, _lock) = prepare_target_with_lock(spec)?;
        apply_spec_locked(spec, &target, &bak_path)?;
    }
    Ok(())
}

/// Guard applying `ClientFileSpec` entries for one-shot `cx exec`, restoring prior entries on drop
/// unless another process (such as a running `cx daemon`) overwrote the target slot in the meantime.
pub struct ScopedClientFilesGuard {
    entries: Vec<(ClientFileSpec, PathBuf, Option<serde_json::Value>)>,
    restored: bool,
}

impl ScopedClientFilesGuard {
    pub fn apply(files: &[ClientFileSpec]) -> anyhow::Result<Self> {
        let mut entries = Vec::with_capacity(files.len());
        for spec in files {
            let (target, bak_path, _lock) = prepare_target_with_lock(spec)?;
            let prior_leaf = apply_spec_locked(spec, &target, &bak_path)?;
            entries.push((spec.clone(), target, prior_leaf));
        }
        Ok(Self {
            entries,
            restored: false,
        })
    }

    pub fn restore(&mut self) {
        if self.restored {
            return;
        }
        self.restored = true;
        for (spec, target, prior_leaf) in self.entries.iter().rev() {
            let Ok((lock_path, _)) = lock_and_backup_paths(target) else {
                continue;
            };
            let Ok(_lock) = FlockGuard::lock_blocking(&lock_path) else {
                continue;
            };
            let Ok(raw) = fs::read(target) else {
                continue;
            };
            let Ok(serde_json::Value::Object(mut root_map)) =
                serde_json::from_slice::<serde_json::Value>(&raw)
            else {
                continue;
            };
            let view = serde_json::Value::Object(root_map.clone());
            if json_get_at_path(&view, &spec.key_path) != Some(&spec.value) {
                continue;
            }
            match prior_leaf {
                Some(old) => {
                    let _ = json_set_at_path(&mut root_map, &spec.key_path, old.clone());
                }
                None => json_remove_at_path(&mut root_map, &spec.key_path),
            }
            if let Ok(mut out) = serde_json::to_vec_pretty(&serde_json::Value::Object(root_map)) {
                out.push(b'\n');
                if out != raw {
                    let _ = write_private_file_atomic(target, &out);
                }
            }
        }
    }
}

impl Drop for ScopedClientFilesGuard {
    fn drop(&mut self) {
        self.restore();
    }
}

fn parse_valid_fallback_host(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    let stripped = trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("http://"))
        .unwrap_or(trimmed);
    let host = stripped.split('/').next().unwrap_or("").trim();
    if host.is_empty()
        || !host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b':'))
    {
        return None;
    }
    Some(host.to_string())
}

fn render_posix_unwrap_header(cmd_name: &str) -> String {
    format!(
        r#"#!/bin/sh
_cx_shim_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)
_cx_p_rem="${{PATH:-}}"
_cx_new_path=""
while [ -n "$_cx_p_rem" ]; do
  case "$_cx_p_rem" in
    *:*)
      _cx_entry="${{_cx_p_rem%%:*}}"
      _cx_p_rem="${{_cx_p_rem#*:}}"
      ;;
    *)
      _cx_entry="$_cx_p_rem"
      _cx_p_rem=""
      ;;
  esac
  if [ -n "$_cx_entry" ] && [ "$_cx_entry" != "$_cx_shim_dir" ]; then
    _cx_entry_phys="$_cx_entry"
    if [ -d "$_cx_entry" ]; then
      _cx_entry_phys=$(CDPATH= cd -- "$_cx_entry" 2>/dev/null && pwd -P || printf '%s' "$_cx_entry")
    fi
    if [ "$_cx_entry_phys" != "$_cx_shim_dir" ]; then
      _cx_new_path="${{_cx_new_path:+$_cx_new_path:}}$_cx_entry"
    fi
  fi
done
PATH="$_cx_new_path"
export PATH

_cx_real_cmd=$(command -v {cmd_name} 2>/dev/null || true)
if [ -z "$_cx_real_cmd" ]; then
  printf '%s\n' "cx {cmd_name} shim: could not find real '{cmd_name}' binary in PATH" >&2
  exit 127
fi
"#
    )
}

fn render_fj_shim_script() -> String {
    let mut s = render_posix_unwrap_header("fj");
    s.push_str(
        r#"
if [ "$#" -eq 0 ]; then
  exec "$_cx_real_cmd"
fi

for _cx_arg in "$@"; do
  case "$_cx_arg" in
    -H|--host|--host=*|-C|--cwd|--cwd=*|-h|--help|help|version|completion|*.*/*/*)
      exec "$_cx_real_cmd" "$@"
      ;;
  esac
done

_cx_raw_host="${FJ_FALLBACK_HOST:-}"
_cx_fj_host="${_cx_raw_host#http://}"
_cx_fj_host="${_cx_fj_host#https://}"
_cx_fj_host="${_cx_fj_host%%/*}"

if [ -n "$_cx_fj_host" ] && git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
  _cx_remotes=$(git remote -v 2>/dev/null || true)
  if [ -n "$_cx_remotes" ]; then
    case "$_cx_remotes" in
      *"$_cx_fj_host"*) ;;
      *) exec "$_cx_real_cmd" --host "$_cx_fj_host" "$@" ;;
    esac
  fi
fi

exec "$_cx_real_cmd" "$@"
"#,
    );
    s
}

fn render_gh_shim_script() -> String {
    let mut s = render_posix_unwrap_header("gh");
    s.push_str(
        r#"
case "${CX_ALLOW_HOST_KEYRING:-}" in
  1|true|TRUE|yes|YES)
    ;;
  *)
    unset GNOME_KEYRING_CONTROL GNOME_KEYRING_PID KWALLET5_SOCKET SECRET_SERVICE_BUS_NAME
    DBUS_SESSION_BUS_ADDRESS="unix:path=/dev/null"
    export DBUS_SESSION_BUS_ADDRESS
    if [ -z "${GH_CONFIG_DIR:-}" ]; then
      _cx_gh_cfg="$(CDPATH= cd -- "$_cx_shim_dir/.." && pwd -P)/gh-config"
      if [ -d "$_cx_gh_cfg" ]; then
        GH_CONFIG_DIR="$_cx_gh_cfg"
        export GH_CONFIG_DIR
      fi
    fi
    ;;
esac

exec "$_cx_real_cmd" "$@"
"#,
    );
    s
}

fn write_shim_file(bin_dir: &Path, name: &str, script: &str) -> anyhow::Result<()> {
    let shim_path = bin_dir.join(name);
    if let Ok(meta) = fs::symlink_metadata(&shim_path)
        && meta.is_symlink()
    {
        let _ = fs::remove_file(&shim_path);
    }
    write_private_file_with_mode_atomic(&shim_path, script.as_bytes(), 0o700)
}

fn prepare_isolated_gh_config_dir(
    bin_dir: &Path,
    xdg_config_dir: Option<&Path>,
) -> anyhow::Result<()> {
    let gh_cfg_dir = bin_dir.parent().unwrap_or(bin_dir).join("gh-config");
    verify_private_owned_dir(&gh_cfg_dir)?;
    let _ = fs::remove_file(gh_cfg_dir.join("hosts.yml"));

    let dst_cfg = gh_cfg_dir.join("config.yml");
    let _ = fs::remove_file(&dst_cfg);
    if let Some(xdg_cfg) = xdg_config_dir {
        let src_cfg = xdg_cfg.join("gh").join("config.yml");
        if fs::symlink_metadata(&src_cfg).is_ok() {
            let _ = std::os::unix::fs::symlink(&src_cfg, &dst_cfg);
        }
    }
    Ok(())
}

fn sanitize_aws_region(raw: Option<&str>) -> &str {
    match raw.map(str::trim) {
        Some(r)
            if !r.is_empty()
                && r.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_') =>
        {
            r
        }
        _ => "us-east-1",
    }
}

/// Create `<bin_dir>/../aws-config` holding a secretless `credentials` stub and a `config`
/// forcing S3 path-style addressing (so MITM routing works for bucket names behind the proxy).
fn prepare_isolated_aws_config_dir(
    bin_dir: &Path,
    client: &ClientLaunchSpec,
) -> anyhow::Result<PathBuf> {
    let aws_cfg_dir = bin_dir.parent().unwrap_or(bin_dir).join("aws-config");
    verify_private_owned_dir(&aws_cfg_dir)?;

    let region = sanitize_aws_region(
        client
            .env_inject
            .get("AWS_REGION")
            .or_else(|| client.env_inject.get("AWS_DEFAULT_REGION"))
            .map(String::as_str),
    );

    write_private_file_atomic(
        &aws_cfg_dir.join("credentials"),
        b"# Managed by cx (secretless virtual credentials via environment)\n",
    )?;
    // AWS endpoints (including S3 virtual-hosted `bucket.s3.<region>.amazonaws.com`) are
    // covered by the provider's wildcard hosts, so let the SDK choose `auto`. Custom
    // S3-compatible endpoints (R2/MinIO/...) keep path-style addressing unless their endpoint
    // is itself an AWS endpoint.
    let addressing_style = aws_s3_addressing_style(client);
    write_private_file_atomic(
        &aws_cfg_dir.join("config"),
        format!(
            "[default]\nregion = {region}\ns3 =\n    addressing_style = {addressing_style}\n"
        )
        .as_bytes(),
    )?;
    Ok(aws_cfg_dir)
}

fn aws_s3_addressing_style(client: &ClientLaunchSpec) -> &'static str {
    let Some(endpoint) = client
        .env_inject
        .get("AWS_ENDPOINT_URL_S3")
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
    else {
        return "auto";
    };
    let Some(host) = crate::console_api::extract_url_host(endpoint) else {
        return "path";
    };
    let host = host.to_ascii_lowercase();
    let is_aws_endpoint = host == "amazonaws.com"
        || host.ends_with(".amazonaws.com")
        || host.ends_with(".amazonaws.com.cn")
        || host.ends_with(".api.aws");
    if is_aws_endpoint { "auto" } else { "path" }
}

fn render_aws_shim_script() -> String {
    let mut s = render_posix_unwrap_header("aws");
    s.push_str(
        r#"
case "${CX_ALLOW_HOST_AWS_CONFIG:-}" in
  1|true|TRUE|yes|YES)
    ;;
  *)
    unset AWS_SESSION_TOKEN AWS_SECURITY_TOKEN AWS_PROFILE AWS_DEFAULT_PROFILE AWS_WEB_IDENTITY_TOKEN_FILE AWS_ROLE_ARN AWS_ROLE_SESSION_NAME AWS_CONTAINER_CREDENTIALS_RELATIVE_URI AWS_CONTAINER_CREDENTIALS_FULL_URI AWS_CONTAINER_AUTHORIZATION_TOKEN AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE
    _cx_aws_cfg="$(CDPATH= cd -- "$_cx_shim_dir/.." && pwd -P)/aws-config"
    if [ -z "${AWS_CONFIG_FILE:-}" ] && [ -e "$_cx_aws_cfg/config" ]; then
      AWS_CONFIG_FILE="$_cx_aws_cfg/config"
      export AWS_CONFIG_FILE
    fi
    if [ -z "${AWS_SHARED_CREDENTIALS_FILE:-}" ] && [ -e "$_cx_aws_cfg/credentials" ]; then
      AWS_SHARED_CREDENTIALS_FILE="$_cx_aws_cfg/credentials"
      export AWS_SHARED_CREDENTIALS_FILE
    fi
    ;;
esac

exec "$_cx_real_cmd" "$@"
"#,
    );
    s
}

/// Generate runtime CLI shims in `bin_dir` (`fj` non-Forgejo-repo fallback wrapper and
/// `gh` isolated D-Bus keyring / `gh-config` wrapper) when enabled by launch env vars.
pub fn write_client_shims(bin_dir: &Path, client: &ClientLaunchSpec) -> anyhow::Result<bool> {
    let xdg_cfg = resolve_root_dir(ClientFileRoot::XdgConfig).ok();
    write_client_shims_with_xdg_config(bin_dir, client, xdg_cfg.as_deref())
}

fn render_mcpx_shim_script() -> String {
    r#"#!/bin/sh
set -eu
_cx_shim_dir="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)"
_cx_bin="${CX_BIN:-}"
if [ -z "$_cx_bin" ]; then
  _cx_p_rem="${PATH:-}"
  _cx_new_path=""
  while [ -n "$_cx_p_rem" ]; do
    case "$_cx_p_rem" in
      *:*)
        _cx_entry="${_cx_p_rem%%:*}"
        _cx_p_rem="${_cx_p_rem#*:}"
        ;;
      *)
        _cx_entry="$_cx_p_rem"
        _cx_p_rem=""
        ;;
    esac
    if [ -n "$_cx_entry" ] && [ "$_cx_entry" != "$_cx_shim_dir" ]; then
      _cx_entry_phys="$_cx_entry"
      if [ -d "$_cx_entry" ]; then
        _cx_entry_phys=$(CDPATH= cd -- "$_cx_entry" 2>/dev/null && pwd -P || printf '%s' "$_cx_entry")
      fi
      if [ "$_cx_entry_phys" != "$_cx_shim_dir" ]; then
        _cx_new_path="${_cx_new_path:+$_cx_new_path:}$_cx_entry"
      fi
    fi
  done
  _cx_bin="$(PATH="$_cx_new_path" command -v cx 2>/dev/null || true)"
fi
if [ -z "$_cx_bin" ]; then
  echo "cx: 'cx' binary not found for mcpx shim (set CX_BIN or ensure cx is on PATH)" >&2
  exit 127
fi
exec "$_cx_bin" mcp __shim-mcpx "$@"
"#
    .to_string()
}

/// Generate the live loopback `mcpx` shim inside `bin_dir` so activated shells transparently
/// proxy `mcpx` commands to `cx-server` without writing any local `mcpx.toml` file.
pub fn write_daemon_mcpx_shim(bin_dir: &Path) -> anyhow::Result<()> {
    verify_private_owned_dir(bin_dir)?;
    write_shim_file(bin_dir, "mcpx", &render_mcpx_shim_script())
}

const PYTHON_SITECUSTOMIZE_PY: &str = r#"# Generated by cx: make Python tools (certifi / requests.Session.send) trust cx's runtime CA.
import importlib.util
import os
import sys


def _cx_chain_other_sitecustomize():
    this_file = os.path.realpath(__file__)
    this_dir = os.path.dirname(this_file)
    for entry in list(sys.path):
        if not entry:
            continue
        try:
            if os.path.realpath(entry) == this_dir:
                continue
            candidate = os.path.join(entry, "sitecustomize.py")
            if os.path.isfile(candidate) and os.path.realpath(candidate) != this_file:
                spec = importlib.util.spec_from_file_location("_cx_chained_sitecustomize", candidate)
                if spec and spec.loader:
                    mod = importlib.util.module_from_spec(spec)
                    spec.loader.exec_module(mod)
                break
        except Exception:
            pass


def _cx_patch_requests_sessions(mod, ca_path):
    session_cls = getattr(mod, "Session", None)
    if session_cls is None or getattr(session_cls, "_cx_patched", False):
        return
    orig_send = session_cls.send

    def _cx_send(self, request, **kwargs):
        if kwargs.get("verify") is None and getattr(self, "verify", True) is True:
            kwargs["verify"] = ca_path
        if not kwargs.get("proxies") and not getattr(self, "proxies", None):
            try:
                merged = self.merge_environment_settings(request.url, {}, None, None, None)
                if merged.get("proxies"):
                    kwargs["proxies"] = merged["proxies"]
            except Exception:
                pass
        return orig_send(self, request, **kwargs)

    session_cls.send = _cx_send
    session_cls._cx_patched = True


def _cx_install_python_ca_hook():
    ca_path = os.environ.get("SSL_CERT_FILE") or os.environ.get("REQUESTS_CA_BUNDLE")
    if not ca_path or not os.path.isfile(ca_path):
        return

    try:
        import certifi

        certifi.where = lambda _p=ca_path: _p
        if hasattr(certifi, "contents"):
            def _cx_contents(_p=ca_path):
                with open(_p, "r", encoding="ascii", errors="ignore") as f:
                    return f.read()

            certifi.contents = _cx_contents
    except Exception:
        pass

    # Lazily patch requests.sessions.Session.send only if/when requests.sessions is imported.
    if "requests.sessions" in sys.modules:
        try:
            _cx_patch_requests_sessions(sys.modules["requests.sessions"], ca_path)
        except Exception:
            pass
        return

    class _CxRequestsLoader:
        def __init__(self, inner):
            self._inner = inner

        def create_module(self, spec):
            if hasattr(self._inner, "create_module"):
                return self._inner.create_module(spec)
            return None

        def exec_module(self, module):
            self._inner.exec_module(module)
            try:
                _cx_patch_requests_sessions(module, ca_path)
            except Exception:
                pass

    class _CxRequestsFinder:
        def __init__(self):
            self._active = False

        def find_spec(self, fullname, path, target=None):
            if fullname != "requests.sessions" or self._active:
                return None
            self._active = True
            try:
                for finder in sys.meta_path:
                    if finder is self:
                        continue
                    find_spec = getattr(finder, "find_spec", None)
                    if find_spec is None:
                        continue
                    spec = find_spec(fullname, path, target)
                    if spec is not None and spec.loader is not None:
                        spec.loader = _CxRequestsLoader(spec.loader)
                        return spec
            except Exception:
                pass
            finally:
                self._active = False
            return None

    try:
        sys.meta_path.insert(0, _CxRequestsFinder())
    except Exception:
        pass


try:
    _cx_install_python_ca_hook()
except Exception:
    pass

try:
    _cx_chain_other_sitecustomize()
except Exception:
    pass
"#;

/// Write `sitecustomize.py` into `python_dir` (0600) so Python CLIs using `certifi` or
/// `requests.Session.send` transparently trust `cx`'s runtime CA bundle via `PYTHONPATH`.
pub fn write_python_sitecustomize(python_dir: &Path) -> anyhow::Result<()> {
    verify_private_owned_dir(python_dir)?;
    write_private_file_atomic(
        &python_dir.join("sitecustomize.py"),
        PYTHON_SITECUSTOMIZE_PY.as_bytes(),
    )?;
    Ok(())
}

pub(crate) fn write_client_shims_with_xdg_config(
    bin_dir: &Path,
    client: &ClientLaunchSpec,
    xdg_config_dir: Option<&Path>,
) -> anyhow::Result<bool> {
    let valid_fj = client
        .env_inject
        .get("FJ_FALLBACK_HOST")
        .and_then(|v| parse_valid_fallback_host(v))
        .is_some();
    let has_gh = client
        .env_inject
        .get("GH_TOKEN")
        .is_some_and(|v| !v.is_empty())
        || client
            .env_inject
            .get("GITHUB_TOKEN")
            .is_some_and(|v| !v.is_empty());

    let has_aws = client
        .env_inject
        .get("AWS_ACCESS_KEY_ID")
        .is_some_and(|v| !v.is_empty());

    if !valid_fj && !has_gh && !has_aws {
        let _ = fs::remove_file(bin_dir.join("fj"));
        let _ = fs::remove_file(bin_dir.join("gh"));
        let _ = fs::remove_file(bin_dir.join("aws"));
        return Ok(false);
    }

    verify_private_owned_dir(bin_dir)?;

    if valid_fj {
        write_shim_file(bin_dir, "fj", &render_fj_shim_script())?;
    } else {
        let _ = fs::remove_file(bin_dir.join("fj"));
    }

    if has_gh {
        prepare_isolated_gh_config_dir(bin_dir, xdg_config_dir)?;
        write_shim_file(bin_dir, "gh", &render_gh_shim_script())?;
    } else {
        let _ = fs::remove_file(bin_dir.join("gh"));
    }

    if has_aws {
        prepare_isolated_aws_config_dir(bin_dir, client)?;
        write_shim_file(bin_dir, "aws", &render_aws_shim_script())?;
    } else {
        let _ = fs::remove_file(bin_dir.join("aws"));
    }

    Ok(valid_fj || has_gh || has_aws)
}

/// Strip `remove_dir` entries from a colon-separated `PATH` value.
pub fn strip_dir_from_path(path_val: &str, remove_dir: &str) -> String {
    let target = remove_dir.trim();
    if target.is_empty() {
        return path_val.to_string();
    }
    let target_canon = fs::canonicalize(target).ok();
    let kept: Vec<&str> = path_val
        .split(':')
        .filter(|entry| {
            let e = entry.trim();
            if e.is_empty() {
                return false;
            }
            if e == target {
                return false;
            }
            if let (Some(tc), Ok(ec)) = (&target_canon, fs::canonicalize(e))
                && tc == &ec
            {
                return false;
            }
            true
        })
        .collect();
    kept.join(":")
}

/// Helper used by `cx_deactivate` / tests to confirm whether `bin_dir` contains any active shims.
pub fn shim_path_env_with_prefix(existing_path: Option<&str>, bin_dir: &Path) -> BTreeMap<&'static str, String> {
    let mut map = BTreeMap::new();
    let dir_str = bin_dir.display().to_string();
    let new_path = match existing_path {
        Some(p) if !p.is_empty() => format!("{dir_str}:{p}"),
        _ => dir_str,
    };
    map.insert("PATH", new_path);
    map
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;

    fn temp_test_dir(prefix: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "{prefix}-{}-{}",
            std::process::id(),
            cx_crypto::generate_random_token("", 6)
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn sync_client_files_creates_merges_backs_up_once_and_rejects_traversal() {
        let base = temp_test_dir("cx-client-files");
        let xdg_data = base.join("xdg-data");
        let target = xdg_data.join("forgejo-cli/keys.json");

        // Unsafe path rejected cleanly
        let bad = validate_safe_rel_path("../evil.json");
        assert!(bad.is_err());
        assert!(validate_safe_rel_path("/etc/passwd").is_err());

        // Seed existing keys.json with another host + real non-cx token for git.nokiy.net
        fs::create_dir_all(target.parent().unwrap()).unwrap();
        let initial_existing = serde_json::json!({
            "aliases": {},
            "default_ssh": [],
            "hosts": {
                "codeberg.org": { "type": "Application", "token": "real_codeberg_tok" },
                "git.nokiy.net": { "type": "Application", "token": "real_nokiy_tok" }
            }
        });
        fs::write(&target, serde_json::to_vec_pretty(&initial_existing).unwrap()).unwrap();

        let spec = ClientFileSpec {
            root: ClientFileRoot::XdgData,
            rel_path: "forgejo-cli/keys.json".into(),
            format: ClientFileFormat::JsonMerge,
            key_path: vec!["hosts".into(), "git.nokiy.net".into()],
            value: serde_json::json!({ "type": "Application", "token": "fj_cx_daemon_1" }),
            defaults: Some(serde_json::json!({
                "aliases": {},
                "default_ssh": [],
                "hosts": {}
            })),
            virtual_key: "fj_cx_daemon_1".into(),
            virtual_key_prefix: "fj_cx_".into(),
        };

        // Drive via apply_spec_locked / ensure_safe_parent_dirs directly to avoid mutating global process env
        let resolved_target = ensure_safe_parent_dirs(&xdg_data, Path::new(&spec.rel_path)).unwrap();
        assert_eq!(resolved_target, target);
        let (lock_path, bak_path) = lock_and_backup_paths(&resolved_target).unwrap();
        let _lock = FlockGuard::lock_blocking(&lock_path).unwrap();
        let prior = apply_spec_locked(&spec, &resolved_target, &bak_path).unwrap();
        assert_eq!(
            prior.unwrap()["token"],
            serde_json::json!("real_nokiy_tok")
        );
        drop(_lock);

        // Verify codeberg.org preserved, git.nokiy.net updated, and .pre-cx.bak created with real_nokiy_tok & 0600
        let updated: serde_json::Value =
            serde_json::from_slice(&fs::read(&target).unwrap()).unwrap();
        assert_eq!(updated["hosts"]["codeberg.org"]["token"], "real_codeberg_tok");
        assert_eq!(updated["hosts"]["git.nokiy.net"]["token"], "fj_cx_daemon_1");
        assert_eq!(fs::metadata(&target).unwrap().mode() & 0o777, 0o600);

        let bak: serde_json::Value = serde_json::from_slice(&fs::read(&bak_path).unwrap()).unwrap();
        assert_eq!(bak["hosts"]["git.nokiy.net"]["token"], "real_nokiy_tok");
        assert_eq!(fs::metadata(&bak_path).unwrap().mode() & 0o777, 0o600);

        // Test ScopedClientFilesGuard style restore after temporary overwrite
        let exec_spec = ClientFileSpec {
            value: serde_json::json!({ "type": "Application", "token": "fj_cx_exec_tmp" }),
            virtual_key: "fj_cx_exec_tmp".into(),
            ..spec.clone()
        };
        let mut guard = {
            let _lock = FlockGuard::lock_blocking(&lock_path).unwrap();
            let prior_exec = apply_spec_locked(&exec_spec, &resolved_target, &bak_path).unwrap();
            ScopedClientFilesGuard {
                entries: vec![(exec_spec.clone(), resolved_target.clone(), prior_exec)],
                restored: false,
            }
        };
        let during_exec: serde_json::Value =
            serde_json::from_slice(&fs::read(&target).unwrap()).unwrap();
        assert_eq!(during_exec["hosts"]["git.nokiy.net"]["token"], "fj_cx_exec_tmp");

        guard.restore();
        let after_restore: serde_json::Value =
            serde_json::from_slice(&fs::read(&target).unwrap()).unwrap();
        assert_eq!(after_restore["hosts"]["git.nokiy.net"]["token"], "fj_cx_daemon_1");
        // Backup must STILL preserve original pre-cx real token!
        let bak_after: serde_json::Value =
            serde_json::from_slice(&fs::read(&bak_path).unwrap()).unwrap();
        assert_eq!(bak_after["hosts"]["git.nokiy.net"]["token"], "real_nokiy_tok");

        // Fresh empty file initialization from defaults
        let fresh_target = ensure_safe_parent_dirs(&xdg_data, Path::new("fresh/keys.json")).unwrap();
        let fresh_spec = ClientFileSpec {
            rel_path: "fresh/keys.json".into(),
            ..spec
        };
        let (fl, fb) = lock_and_backup_paths(&fresh_target).unwrap();
        let _lk = FlockGuard::lock_blocking(&fl).unwrap();
        assert!(apply_spec_locked(&fresh_spec, &fresh_target, &fb).unwrap().is_none());
        let fresh_json: serde_json::Value =
            serde_json::from_slice(&fs::read(&fresh_target).unwrap()).unwrap();
        assert_eq!(fresh_json["aliases"], serde_json::json!({}));
        assert_eq!(fresh_json["default_ssh"], serde_json::json!([]));
        assert_eq!(fresh_json["hosts"]["git.nokiy.net"]["token"], "fj_cx_daemon_1");

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn write_client_shims_routes_fj_without_recursion() {
        let base = temp_test_dir("cx-client-shim");
        let shim_bin = base.join("shim-bin");
        let real_bin = base.join("real-bin");
        let empty_dir = base.join("empty-dir");
        let gh_repo = base.join("gh-repo");
        let fj_repo = base.join("fj-repo");
        fs::create_dir_all(&real_bin).unwrap();
        fs::create_dir_all(&empty_dir).unwrap();
        fs::create_dir_all(&gh_repo).unwrap();
        fs::create_dir_all(&fj_repo).unwrap();

        let fake_fj = real_bin.join("fj");
        fs::write(&fake_fj, "#!/bin/sh\nprintf 'REAL_FJ ARGS:%s\\n' \"$*\"\n").unwrap();
        fs::set_permissions(&fake_fj, fs::Permissions::from_mode(0o755)).unwrap();

        Command::new("git").arg("init").arg("-q").arg(&gh_repo).status().unwrap();
        Command::new("git")
            .args(["-C", gh_repo.to_str().unwrap(), "remote", "add", "origin", "git@github.com:reonokiy/cx.git"])
            .status()
            .unwrap();

        Command::new("git").arg("init").arg("-q").arg(&fj_repo).status().unwrap();
        Command::new("git")
            .args(["-C", fj_repo.to_str().unwrap(), "remote", "add", "origin", "git@git.nokiy.net:reonokiy/403.git"])
            .status()
            .unwrap();

        let client = ClientLaunchSpec {
            env_inject: BTreeMap::from([(
                "FJ_FALLBACK_HOST".into(),
                "https://git.nokiy.net".into(),
            )]),
            git_rewrites: vec![],
            files: vec![],
            mcp_servers: vec![],
        };
        assert!(write_client_shims(&shim_bin, &client).unwrap());
        let shim_fj = shim_bin.join("fj");
        assert!(shim_fj.exists());

        let sh_check = Command::new("sh")
            .args(["-n", shim_fj.to_str().unwrap()])
            .status()
            .unwrap();
        assert!(sh_check.success());

        let combined_path = format!(
            "{}:{}:{}",
            shim_bin.display(),
            real_bin.display(),
            std::env::var("PATH").unwrap_or_default()
        );

        // 1. Inside GitHub repo: shim injects `--host git.nokiy.net`
        let out_gh = Command::new(&shim_fj)
            .arg("whoami")
            .current_dir(&gh_repo)
            .env("PATH", &combined_path)
            .env("FJ_FALLBACK_HOST", "https://git.nokiy.net")
            .output()
            .unwrap();
        assert!(out_gh.status.success());
        assert_eq!(
            String::from_utf8_lossy(&out_gh.stdout).trim(),
            "REAL_FJ ARGS:--host git.nokiy.net whoami"
        );

        // 2. Explicit -H other.host passes straight through untouched
        let out_explicit = Command::new(&shim_fj)
            .args(["-H", "codeberg.org", "whoami"])
            .current_dir(&gh_repo)
            .env("PATH", &combined_path)
            .env("FJ_FALLBACK_HOST", "https://git.nokiy.net")
            .output()
            .unwrap();
        assert_eq!(
            String::from_utf8_lossy(&out_explicit.stdout).trim(),
            "REAL_FJ ARGS:-H codeberg.org whoami"
        );

        // 3. Inside Forgejo repo: passes straight through untouched
        let out_fj = Command::new(&shim_fj)
            .arg("whoami")
            .current_dir(&fj_repo)
            .env("PATH", &combined_path)
            .env("FJ_FALLBACK_HOST", "https://git.nokiy.net")
            .output()
            .unwrap();
        assert_eq!(
            String::from_utf8_lossy(&out_fj.stdout).trim(),
            "REAL_FJ ARGS:whoami"
        );

        // 4. Outside git repo: passes straight through untouched (relies on FJ_FALLBACK_HOST)
        let out_empty = Command::new(&shim_fj)
            .arg("whoami")
            .current_dir(&empty_dir)
            .env("PATH", &combined_path)
            .env("FJ_FALLBACK_HOST", "https://git.nokiy.net")
            .output()
            .unwrap();
        assert_eq!(
            String::from_utf8_lossy(&out_empty.stdout).trim(),
            "REAL_FJ ARGS:whoami"
        );

        // Verify strip_dir_from_path cleans shim_bin out
        assert_eq!(
            strip_dir_from_path(&format!("{}:/usr/bin:/bin", shim_bin.display()), &shim_bin.display().to_string()),
            "/usr/bin:/bin"
        );

        // Verify bin/gh shim isolates DBUS + GH_CONFIG_DIR cleanly while respecting CX_ALLOW_HOST_KEYRING
        let xdg_cfg = base.join("xdg-cfg");
        fs::create_dir_all(xdg_cfg.join("gh")).unwrap();
        fs::write(xdg_cfg.join("gh/config.yml"), "git_protocol: https\n").unwrap();
        fs::write(xdg_cfg.join("gh/hosts.yml"), "github.com:\n  oauth_token: old\n").unwrap();

        let fake_gh = real_bin.join("gh");
        fs::write(
            &fake_gh,
            "#!/bin/sh\nprintf 'DBUS=%s CFG=%s HOST_YML=%d CFG_YML=%d PATH=%s ARGS=%s\\n' \\\n  \"${DBUS_SESSION_BUS_ADDRESS:-<unset>}\" \\\n  \"${GH_CONFIG_DIR:-<unset>}\" \\\n  \"$([ -e \"${GH_CONFIG_DIR:-/nonexistent}/hosts.yml\" ] && echo 1 || echo 0)\" \\\n  \"$([ -e \"${GH_CONFIG_DIR:-/nonexistent}/config.yml\" ] && echo 1 || echo 0)\" \\\n  \"$PATH\" \\\n  \"$*\"\n",
        )
        .unwrap();
        fs::set_permissions(&fake_gh, fs::Permissions::from_mode(0o755)).unwrap();

        let gh_client = ClientLaunchSpec {
            env_inject: BTreeMap::from([
                ("GH_TOKEN".into(), "gho_cx_test123".into()),
                ("FJ_FALLBACK_HOST".into(), "https://git.nokiy.net".into()),
            ]),
            git_rewrites: vec![],
            files: vec![],
            mcp_servers: vec![],
        };
        assert!(write_client_shims_with_xdg_config(&shim_bin, &gh_client, Some(&xdg_cfg)).unwrap());
        let shim_gh = shim_bin.join("gh");
        assert!(shim_gh.exists());
        assert!(Command::new("sh").args(["-n", shim_gh.to_str().unwrap()]).status().unwrap().success());

        let out_gh_isolated = Command::new(&shim_gh)
            .args(["auth", "status"])
            .env("PATH", &combined_path)
            .env("DBUS_SESSION_BUS_ADDRESS", "unix:path=/run/user/1000/bus")
            .env("GNOME_KEYRING_CONTROL", "/tmp/keyring")
            .env_remove("GH_CONFIG_DIR")
            .env_remove("CX_ALLOW_HOST_KEYRING")
            .output()
            .unwrap();
        assert!(out_gh_isolated.status.success());
        let out_str = String::from_utf8_lossy(&out_gh_isolated.stdout);
        assert!(out_str.contains("DBUS=unix:path=/dev/null"), "got:\n{out_str}");
        assert!(out_str.contains(&format!("CFG={}", base.join("gh-config").display())), "got:\n{out_str}");
        assert!(out_str.contains("HOST_YML=0"), "got:\n{out_str}");
        assert!(out_str.contains("CFG_YML=1"), "got:\n{out_str}");
        assert!(!out_str.contains(&shim_bin.display().to_string()), "got:\n{out_str}");
        assert!(out_str.contains("ARGS=auth status"), "got:\n{out_str}");

        // With CX_ALLOW_HOST_KEYRING=1, host D-Bus and default GH_CONFIG_DIR stay untouched
        let out_gh_allowed = Command::new(&shim_gh)
            .args(["auth", "status"])
            .env("PATH", &combined_path)
            .env("DBUS_SESSION_BUS_ADDRESS", "unix:path=/run/user/1000/bus")
            .env("CX_ALLOW_HOST_KEYRING", "1")
            .env_remove("GH_CONFIG_DIR")
            .output()
            .unwrap();
        let allowed_str = String::from_utf8_lossy(&out_gh_allowed.stdout);
        assert!(allowed_str.contains("DBUS=unix:path=/run/user/1000/bus"), "got:\n{allowed_str}");
        assert!(allowed_str.contains("CFG=<unset>"), "got:\n{allowed_str}");

        // Verify write_daemon_mcpx_shim installs an executable `mcpx` shim invoking `cx mcp __shim-mcpx`
        write_daemon_mcpx_shim(&shim_bin).unwrap();
        let shim_mcpx = shim_bin.join("mcpx");
        assert!(shim_mcpx.exists());
        assert!(Command::new("sh").args(["-n", shim_mcpx.to_str().unwrap()]).status().unwrap().success());
        let fake_cx = real_bin.join("cx");
        fs::write(&fake_cx, "#!/bin/sh\nprintf 'CX_CALLED:%s\\n' \"$*\"\n").unwrap();
        fs::set_permissions(&fake_cx, fs::Permissions::from_mode(0o755)).unwrap();
        let out_mcpx = Command::new(&shim_mcpx)
            .args(["tools", "ops-mcp"])
            .env("PATH", &combined_path)
            .env_remove("CX_BIN")
            .output()
            .unwrap();
        assert!(out_mcpx.status.success());
        assert_eq!(
            String::from_utf8_lossy(&out_mcpx.stdout).trim(),
            "CX_CALLED:mcp __shim-mcpx tools ops-mcp"
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn sanitize_aws_region_accepts_only_safe_values() {
        assert_eq!(sanitize_aws_region(Some(" eu-west_1 ")), "eu-west_1");
        assert_eq!(sanitize_aws_region(None), "us-east-1");
        assert_eq!(sanitize_aws_region(Some("")), "us-east-1");
        assert_eq!(sanitize_aws_region(Some("us\nevil=1")), "us-east-1");
        assert_eq!(sanitize_aws_region(Some("a b")), "us-east-1");
    }

    #[test]
    fn aws_s3_addressing_style_auto_for_aws_and_path_for_custom_endpoints() {
        let make = |endpoint: Option<&str>| {
            let mut env_inject = BTreeMap::from([("AWS_ACCESS_KEY_ID".into(), "AKIA_cx".into())]);
            if let Some(ep) = endpoint {
                env_inject.insert("AWS_ENDPOINT_URL_S3".into(), ep.into());
            }
            ClientLaunchSpec {
                env_inject,
                git_rewrites: vec![],
                files: vec![],
                mcp_servers: vec![],
            }
        };
        assert_eq!(aws_s3_addressing_style(&make(None)), "auto");
        assert_eq!(
            aws_s3_addressing_style(&make(Some("https://s3.us-east-1.amazonaws.com"))),
            "auto"
        );
        assert_eq!(
            aws_s3_addressing_style(&make(Some("https://bucket.s3.us-east-1.amazonaws.com"))),
            "auto"
        );
        assert_eq!(
            aws_s3_addressing_style(&make(Some("https://acct.r2.cloudflarestorage.com"))),
            "path"
        );
        assert_eq!(
            aws_s3_addressing_style(&make(Some("https://minio.corp.example.com:9000"))),
            "path"
        );
    }

    #[test]
    fn write_client_shims_aws_isolates_config_and_credentials() {
        let base = temp_test_dir("cx-client-aws-shim");
        let shim_bin = base.join("shim-bin");
        let real_bin = base.join("real-bin");
        fs::create_dir_all(&real_bin).unwrap();

        let fake_aws = real_bin.join("aws");
        fs::write(
            &fake_aws,
            "#!/bin/sh\nprintf 'TOKEN=%s PROFILE=%s CFG=%s CREDS=%s ARGS=%s\\n' \\\n  \"${AWS_SESSION_TOKEN:-<unset>}\" \"${AWS_PROFILE:-<unset>}\" \\\n  \"${AWS_CONFIG_FILE:-<unset>}\" \"${AWS_SHARED_CREDENTIALS_FILE:-<unset>}\" \"$*\"\n",
        )
        .unwrap();
        fs::set_permissions(&fake_aws, fs::Permissions::from_mode(0o755)).unwrap();

        let client = ClientLaunchSpec {
            env_inject: BTreeMap::from([
                ("AWS_ACCESS_KEY_ID".into(), "AKIA_cx_test".into()),
                ("AWS_SECRET_ACCESS_KEY".into(), "secret".into()),
                ("AWS_REGION".into(), "eu-central-1".into()),
            ]),
            git_rewrites: vec![],
            files: vec![],
            mcp_servers: vec![],
        };
        assert!(write_client_shims(&shim_bin, &client).unwrap());
        let shim_aws = shim_bin.join("aws");
        assert!(shim_aws.exists());
        assert!(
            Command::new("sh")
                .args(["-n", shim_aws.to_str().unwrap()])
                .status()
                .unwrap()
                .success()
        );

        let cfg_dir = base.join("aws-config");
        let cfg = fs::read_to_string(cfg_dir.join("config")).unwrap();
        assert_eq!(
            cfg,
            "[default]\nregion = eu-central-1\ns3 =\n    addressing_style = auto\n"
        );
        let creds = fs::read_to_string(cfg_dir.join("credentials")).unwrap();
        assert!(creds.starts_with("# Managed by cx"));
        assert!(!creds.contains("AKIA_cx_test") && !creds.contains("aws_secret_access_key"));
        assert_eq!(fs::metadata(cfg_dir.join("config")).unwrap().mode() & 0o777, 0o600);
        assert_eq!(
            fs::metadata(cfg_dir.join("credentials")).unwrap().mode() & 0o777,
            0o600
        );

        let combined_path = format!(
            "{}:{}:{}",
            shim_bin.display(),
            real_bin.display(),
            std::env::var("PATH").unwrap_or_default()
        );
        let run = |allow: Option<&str>| {
            let mut c = Command::new(&shim_aws);
            c.args(["s3", "ls"])
                .env("PATH", &combined_path)
                .env("AWS_SESSION_TOKEN", "host-token")
                .env("AWS_PROFILE", "host-profile")
                .env_remove("AWS_CONFIG_FILE")
                .env_remove("AWS_SHARED_CREDENTIALS_FILE")
                .env_remove("CX_ALLOW_HOST_AWS_CONFIG");
            if let Some(v) = allow {
                c.env("CX_ALLOW_HOST_AWS_CONFIG", v);
            }
            String::from_utf8_lossy(&c.output().unwrap().stdout).to_string()
        };

        let isolated = run(None);
        assert!(isolated.contains("TOKEN=<unset>"), "got:\n{isolated}");
        assert!(isolated.contains("PROFILE=<unset>"), "got:\n{isolated}");
        assert!(
            isolated.contains(&format!("CFG={}", cfg_dir.join("config").display())),
            "got:\n{isolated}"
        );
        assert!(
            isolated.contains(&format!("CREDS={}", cfg_dir.join("credentials").display())),
            "got:\n{isolated}"
        );
        assert!(isolated.contains("ARGS=s3 ls"), "got:\n{isolated}");

        let bypass = run(Some("1"));
        assert!(bypass.contains("TOKEN=host-token"), "got:\n{bypass}");
        assert!(bypass.contains("PROFILE=host-profile"), "got:\n{bypass}");
        assert!(bypass.contains("CFG=<unset>"), "got:\n{bypass}");
        assert!(bypass.contains("CREDS=<unset>"), "got:\n{bypass}");

        // Dropping AWS credentials removes the shim again
        let no_aws = ClientLaunchSpec {
            env_inject: BTreeMap::from([("GH_TOKEN".into(), "gho_x".into())]),
            git_rewrites: vec![],
            files: vec![],
            mcp_servers: vec![],
        };
        assert!(write_client_shims_with_xdg_config(&shim_bin, &no_aws, None).unwrap());
        assert!(!shim_aws.exists());

        let _ = fs::remove_dir_all(&base);
    }
}
