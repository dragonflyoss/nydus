//! Byte-path manipulation and OCI whiteout markers shared by tar normalization
//! and multi-layer merging.

use nydus_error::Result;

/// OCI whiteout entry name prefix.
pub(super) const OCI_WHITEOUT_PREFIX: &[u8] = b".wh.";

/// OCI opaque directory marker name.
pub(super) const OCI_OPAQUE_MARKER: &[u8] = b".wh..wh..opq";

/// Maximum symlink steps followed by [`resolve_root_path`], matching
/// containerd continuity's `fs.RootPath`.
const MAX_LINKS_WALKED: usize = 255;

/// Outcome of one `lstat` step during [`resolve_root_path`].
pub(super) enum RootPathLstat {
    /// The path is a symlink pointing to the given target bytes.
    Symlink(Vec<u8>),

    /// The path is not a symlink (or does not exist); keep walking.
    Continue,

    /// Resolution must stop and report `Ok(None)`.
    Stop,
}

/// Go's `path.Clean` over arbitrary byte paths.
pub(super) fn clean(path: &[u8]) -> Vec<u8> {
    if path.is_empty() {
        return b".".to_vec();
    }

    let rooted = path[0] == b'/';
    let len = path.len();
    let mut out = Vec::with_capacity(len);
    let (mut read_idx, mut dotdot) = if rooted {
        out.push(b'/');
        (1, 1)
    } else {
        (0, 0)
    };

    while read_idx < len {
        if path[read_idx] == b'/'
            || (path[read_idx] == b'.' && (read_idx + 1 == len || path[read_idx + 1] == b'/'))
        {
            read_idx += 1;
        } else if path[read_idx] == b'.'
            && path[read_idx + 1] == b'.'
            && (read_idx + 2 == len || path[read_idx + 2] == b'/')
        {
            read_idx += 2;

            if out.len() > dotdot {
                let mut write_idx = out.len() - 1;
                while write_idx > dotdot && out[write_idx] != b'/' {
                    write_idx -= 1;
                }
                out.truncate(write_idx);
            } else if !rooted {
                if !out.is_empty() {
                    out.push(b'/');
                }
                out.extend_from_slice(b"..");
                dotdot = out.len();
            }
        } else {
            if (rooted && out.len() != 1) || (!rooted && !out.is_empty()) {
                out.push(b'/');
            }

            while read_idx < len && path[read_idx] != b'/' {
                out.push(path[read_idx]);
                read_idx += 1;
            }
        }
    }

    if out.is_empty() {
        out.push(b'.');
    }

    out
}

/// Go's `path.Join` over byte path slices.
pub(super) fn join(parts: &[&[u8]]) -> Vec<u8> {
    let parts: Vec<&[u8]> = parts
        .iter()
        .copied()
        .filter(|part| !part.is_empty())
        .collect();
    if parts.is_empty() {
        return Vec::new();
    }

    clean(&parts.join(&b'/'))
}

/// Go's `path.Split`: returns everything up to the last slash and the remainder.
pub(super) fn split(path: &[u8]) -> (&[u8], &[u8]) {
    match path.iter().rposition(|&c| c == b'/') {
        Some(idx) => path.split_at(idx + 1),
        None => (&[], path),
    }
}

/// Splits a `/`-separated byte path into non-empty components.
pub(super) fn split_components(path: &[u8]) -> Vec<&[u8]> {
    path.split(|&b| b == b'/')
        .filter(|component| !component.is_empty())
        .collect()
}

/// Splits a `/`-separated byte path into owned non-empty components.
pub(super) fn split_owned_components(path: &[u8]) -> Vec<Vec<u8>> {
    split_components(path).into_iter().map(Vec::from).collect()
}

/// Resolves `path` within a root through symlinks returned by `lstat`, matching
/// containerd continuity's `fs.RootPath` (iterative `walkLinks`, 255-link budget).
///
/// Returns `Ok(None)` if `lstat` returns [`RootPathLstat::Stop`] or more than
/// 255 symlinks are traversed.
pub(super) fn resolve_root_path(
    path: &[u8],
    mut lstat: impl FnMut(&[u8]) -> Result<RootPathLstat>,
) -> Result<Option<Vec<u8>>> {
    if path.is_empty() {
        return Ok(Some(b"/".to_vec()));
    }

    let mut walk_link = |candidate: &[u8], walked: &mut usize| -> Result<Option<(Vec<u8>, bool)>> {
        if *walked > MAX_LINKS_WALKED {
            return Ok(None);
        }

        let cleaned = join(&[b"/", candidate]);
        if cleaned == b"/" {
            return Ok(Some((cleaned, false)));
        }

        match lstat(&cleaned)? {
            RootPathLstat::Symlink(target) => {
                *walked += 1;
                Ok(Some((target, true)))
            }
            RootPathLstat::Continue => Ok(Some((cleaned, false))),
            RootPathLstat::Stop => Ok(None),
        }
    };

    let mut current = path.to_vec();
    let mut walked = 0usize;

    loop {
        let before = walked;
        let mut components = current.split(|&c| c == b'/').filter(|c| !c.is_empty());
        let mut dir = if current.starts_with(b"/") {
            b"/".to_vec()
        } else {
            let Some((first, _)) = walk_link(components.next().unwrap_or_default(), &mut walked)?
            else {
                return Ok(None);
            };
            first
        };

        for component in components {
            let Some((next, is_link)) = walk_link(&join(&[&dir, component]), &mut walked)? else {
                return Ok(None);
            };

            dir = if !is_link || next.starts_with(b"/") {
                next
            } else {
                join(&[&dir, &next])
            };
        }

        current = dir;
        if before == walked {
            let next = join(&[b"/", &current]);
            if current == next {
                return Ok(Some(current));
            }
            current = next;
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::type_complexity)]

    use super::*;

    #[test]
    fn clean_and_join_match_go_path_semantics() {
        let clean_cases = vec![
            (&b""[..], &b"."[..]),
            (b"/", b"/"),
            (b"/a/b/../c//", b"/a/c"),
            (b"a/../../b", b"../b"),
            (b"/../../a", b"/a"),
        ];

        for (input, expected) in clean_cases {
            assert_eq!(clean(input), expected, "input={input:?}");
        }

        let split_cases = vec![
            (&b"/a/b"[..], (&b"/a/"[..], &b"b"[..])),
            (b"b", (&b""[..], &b"b"[..])),
        ];

        for (input, expected) in split_cases {
            assert_eq!(split(input), expected, "input={input:?}");
        }

        assert_eq!(join(&[b"/", b"a", b"../b"]), b"/b");
        assert_eq!(split_components(b"/a//b/"), vec![&b"a"[..], &b"b"[..]]);
        assert_eq!(
            split_owned_components(b"/a//b/"),
            vec![b"a".to_vec(), b"b".to_vec()]
        );
    }

    #[test]
    fn resolve_root_path_follows_symlinks_and_stops_on_limit_or_stop() {
        let test_cases: Vec<(&[u8], fn(&[u8]) -> Result<RootPathLstat>, Option<&[u8]>)> = vec![
            (
                b"link/file",
                |candidate| match candidate {
                    b"/link" => Ok(RootPathLstat::Symlink(b"../target".to_vec())),
                    _ => Ok(RootPathLstat::Continue),
                },
                Some(b"/target/file"),
            ),
            (
                b"a/b",
                |candidate| match candidate {
                    b"/a" => Ok(RootPathLstat::Stop),
                    _ => Ok(RootPathLstat::Continue),
                },
                None,
            ),
            (b"a", |_| Ok(RootPathLstat::Symlink(b"/a".to_vec())), None),
        ];

        for (path, lstat, expected) in test_cases {
            let resolved = resolve_root_path(path, lstat).unwrap();
            assert_eq!(resolved.as_deref(), expected, "path={path:?}");
        }
    }
}
