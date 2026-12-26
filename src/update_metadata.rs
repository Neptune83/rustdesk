use hbb_common::{
    anyhow::{anyhow, Context},
    base64::{engine::general_purpose::STANDARD, Engine as _},
    sodiumoxide::{
        self,
        crypto::sign::{verify_detached, PublicKey, Signature},
    },
    ResultType,
};
use serde_derive::Deserialize;
use std::sync::OnceLock;

mod artifact;

#[cfg(target_os = "macos")]
mod offline;

use artifact::{validate_artifact, validate_artifact_file_name, ArtifactUrlPolicy};

#[cfg(target_os = "macos")]
pub(crate) use offline::{verify_offline_update_metadata, OfflineUpdateMetadataRequirements};

const UPDATE_METADATA_SIGNATURE_CONTEXT: &[u8] = b"RustDesk update metadata v1\n";
const UPDATE_APP: &str = "rustdesk";
pub(crate) const PUBLIC_UPDATE_PACKAGE_ID: &str = "rustdesk";
const METADATA_SCHEMA_VERSION: u32 = 1;
const SIGNATURE_SCHEMA_VERSION: u32 = 1;
const SIGNATURE_ALGORITHM: &str = "ed25519";

const TRUSTED_UPDATE_KEYS: &[TrustedUpdateKey] = &[TrustedUpdateKey {
    key_id: "2026-ed25519-main",
    algorithm: SIGNATURE_ALGORITHM,
    public_key: [
        52, 214, 32, 65, 191, 134, 137, 75, 157, 74, 67, 221, 150, 161, 118, 215, 218, 35, 236,
        156, 127, 120, 133, 156, 197, 141, 37, 22, 47, 106, 181, 177,
    ],
}];

#[derive(Deserialize)]
struct UpdateMetadata {
    schema_version: u32,
    app: String,
    package_id: String,
    version: String,
    release_id: String,
    #[serde(rename = "published_at")]
    _published_at: String,
    signature_key_id: String,
    artifacts: Vec<UpdateArtifact>,
}

#[derive(Deserialize)]
struct UpdateArtifact {
    platform: String,
    arch: String,
    format: String,
    url: String,
    file_name: String,
    size: u64,
    sha256: String,
}

#[derive(Deserialize)]
struct UpdateSignature {
    schema_version: u32,
    algorithm: String,
    key_id: String,
    signature: String,
}

struct TrustedUpdateKey {
    key_id: &'static str,
    algorithm: &'static str,
    public_key: [u8; 32],
}

#[derive(Clone, Copy)]
pub(crate) struct UpdateArtifactQuery<'a> {
    pub platform: &'a str,
    pub arch: &'a str,
    pub format: &'a str,
}

#[derive(Clone, Copy)]
pub(crate) struct UpdateMetadataRequirements<'a> {
    pub expected_version: &'a str,
    pub expected_release_id: &'a str,
    pub expected_artifact_url_prefix: &'a str,
    pub artifact: UpdateArtifactQuery<'a>,
}

#[derive(Clone)]
pub(crate) struct VerifiedUpdateArtifact {
    pub version: String,
    pub url: String,
    #[cfg(target_os = "macos")]
    pub file_name: String,
    pub size: u64,
    pub sha256: String,
}

struct VerificationOptions<'a> {
    requirements: MetadataRequirements<'a>,
    expected_package_id: &'a str,
    artifact_url_policy: ArtifactUrlPolicy<'a>,
    trusted_keys: &'a [TrustedUpdateKey],
}

#[derive(Clone, Copy)]
struct MetadataRequirements<'a> {
    expected_version: &'a str,
    expected_release_id: &'a str,
    artifact: UpdateArtifactQuery<'a>,
}

fn verify_update_metadata_with_options(
    metadata_bytes: &[u8],
    signature_bytes: &[u8],
    options: VerificationOptions<'_>,
) -> ResultType<VerifiedUpdateArtifact> {
    let update_signature: UpdateSignature =
        serde_json::from_slice(signature_bytes).context("invalid update signature JSON")?;
    validate_signature_schema(&update_signature)?;
    let signature = decode_signature(&update_signature.signature)?;
    let trusted_key = options
        .trusted_keys
        .iter()
        .find(|key| {
            key.key_id == update_signature.key_id && key.algorithm == update_signature.algorithm
        })
        .ok_or_else(|| anyhow!("unsupported update signature key"))?;
    verify_metadata_signature(metadata_bytes, &signature, trusted_key)?;
    let metadata: UpdateMetadata =
        serde_json::from_slice(metadata_bytes).context("invalid update metadata JSON")?;
    validate_metadata(&metadata, &update_signature, &options)?;
    let artifact = select_artifact(&metadata, &options.requirements.artifact)?;
    validate_artifact(artifact, options.artifact_url_policy)?;
    Ok(VerifiedUpdateArtifact {
        version: metadata.version.clone(),
        url: artifact.url.clone(),
        #[cfg(target_os = "macos")]
        file_name: artifact.file_name.clone(),
        size: artifact.size,
        sha256: artifact.sha256.clone(),
    })
}

pub(crate) fn verify_update_metadata(
    metadata_bytes: &[u8],
    signature_bytes: &[u8],
    requirements: UpdateMetadataRequirements<'_>,
) -> ResultType<VerifiedUpdateArtifact> {
    let artifact_url_policy =
        ArtifactUrlPolicy::ExactPrefix(requirements.expected_artifact_url_prefix);
    let metadata_requirements = MetadataRequirements {
        expected_version: requirements.expected_version,
        expected_release_id: requirements.expected_release_id,
        artifact: requirements.artifact,
    };
    verify_update_metadata_with_options(
        metadata_bytes,
        signature_bytes,
        VerificationOptions {
            requirements: metadata_requirements,
            expected_package_id: PUBLIC_UPDATE_PACKAGE_ID,
            artifact_url_policy,
            trusted_keys: TRUSTED_UPDATE_KEYS,
        },
    )
}

// ---------------------------------------------------------------------------
// NEPTUNE: own update channel. The metadata is signed with the NEPTUNE ed25519 key (private key
// kept by the administrator, used only when publishing) and the artifacts are served from
// rustdesk.neptune83.fr/maj/ behind mTLS. The official channel is never used by this client.
// ---------------------------------------------------------------------------
pub(crate) const NEPTUNE_UPDATE_BASE_URL: &str = "https://rustdesk.neptune83.fr/maj/";
pub(crate) const NEPTUNE_UPDATE_METADATA_URL: &str =
    "https://rustdesk.neptune83.fr/maj/rustdesk-update.json";
pub(crate) const NEPTUNE_UPDATE_SIGNATURE_URL: &str =
    "https://rustdesk.neptune83.fr/maj/rustdesk-update.json.sig";
/// Identifier handed to the UI as "release page" (prefix + version); never fetched as such.
pub(crate) const NEPTUNE_UPDATE_RELEASE_PREFIX: &str = "https://rustdesk.neptune83.fr/maj/version/";
const NEPTUNE_UPDATE_SIGNATURE_CONTEXT: &[u8] = b"NEPTUNE RustDesk update metadata v1\n";
const NEPTUNE_UPDATE_PACKAGE_ID: &str = "neptune-rustdesk";
const NEPTUNE_TRUSTED_UPDATE_KEYS: &[TrustedUpdateKey] = &[TrustedUpdateKey {
    key_id: "neptune-ed25519-1",
    algorithm: SIGNATURE_ALGORITHM,
    public_key: [138, 131, 87, 179, 159, 203, 100, 167, 39, 91, 253, 188, 107, 209, 65, 39, 225, 160, 50, 6, 9, 136, 78, 81, 1, 245, 143, 123, 65, 44, 121, 125],
}];

#[derive(Deserialize)]
struct NeptuneUpdateMetadata {
    schema_version: u32,
    app: String,
    package_id: String,
    version: String,
    build: u32,
    #[serde(rename = "published_at")]
    _published_at: String,
    signature_key_id: String,
    artifacts: Vec<UpdateArtifact>,
}

pub(crate) struct NeptuneUpdateInfo {
    pub version: String,
    pub build: u32,
}

/// NEPTUNE: verifies the channel metadata and its detached signature. With `query`, also returns
/// the matching artifact, whose URL must be NEPTUNE_UPDATE_BASE_URL + its file name.
pub(crate) fn verify_neptune_update_metadata(
    metadata_bytes: &[u8],
    signature_bytes: &[u8],
    query: Option<&UpdateArtifactQuery<'_>>,
) -> ResultType<(NeptuneUpdateInfo, Option<VerifiedUpdateArtifact>)> {
    let update_signature: UpdateSignature =
        serde_json::from_slice(signature_bytes).context("invalid NEPTUNE update signature JSON")?;
    validate_signature_schema(&update_signature)?;
    let signature = decode_signature(&update_signature.signature)?;
    let trusted_key = NEPTUNE_TRUSTED_UPDATE_KEYS
        .iter()
        .find(|key| {
            key.key_id == update_signature.key_id && key.algorithm == update_signature.algorithm
        })
        .ok_or_else(|| anyhow!("unsupported NEPTUNE update signature key"))?;
    init_sodiumoxide()?;
    let mut signed_bytes =
        Vec::with_capacity(NEPTUNE_UPDATE_SIGNATURE_CONTEXT.len() + metadata_bytes.len());
    signed_bytes.extend_from_slice(NEPTUNE_UPDATE_SIGNATURE_CONTEXT);
    signed_bytes.extend_from_slice(metadata_bytes);
    if !verify_detached(&signature, &signed_bytes, &PublicKey(trusted_key.public_key)) {
        return Err(anyhow!("invalid NEPTUNE update metadata signature"));
    }
    let metadata: NeptuneUpdateMetadata =
        serde_json::from_slice(metadata_bytes).context("invalid NEPTUNE update metadata JSON")?;
    if metadata.schema_version != METADATA_SCHEMA_VERSION {
        return Err(anyhow!("unsupported NEPTUNE update metadata schema version"));
    }
    if metadata.signature_key_id != update_signature.key_id {
        return Err(anyhow!("NEPTUNE update metadata signature key id mismatch"));
    }
    if metadata.app != UPDATE_APP || metadata.package_id != NEPTUNE_UPDATE_PACKAGE_ID {
        return Err(anyhow!("NEPTUNE update metadata app or package id mismatch"));
    }
    if metadata.build == 0 {
        return Err(anyhow!("NEPTUNE update metadata without build number"));
    }
    // The version ends up in an URL segment and in the UI: same character set as file names.
    validate_artifact_file_name(&metadata.version)?;
    for artifact in &metadata.artifacts {
        validate_artifact_file_name(&artifact.file_name)?;
    }
    let verified = match query {
        Some(query) => {
            let mut matches = metadata.artifacts.iter().filter(|artifact| {
                artifact.platform == query.platform
                    && artifact.arch == query.arch
                    && artifact.format == query.format
            });
            let artifact = matches
                .next()
                .ok_or_else(|| anyhow!("matching NEPTUNE update artifact not found"))?;
            if matches.next().is_some() {
                return Err(anyhow!("multiple matching NEPTUNE update artifacts found"));
            }
            validate_artifact(artifact, ArtifactUrlPolicy::ExactPrefix(NEPTUNE_UPDATE_BASE_URL))?;
            Some(VerifiedUpdateArtifact {
                version: metadata.version.clone(),
                url: artifact.url.clone(),
                #[cfg(target_os = "macos")]
                file_name: artifact.file_name.clone(),
                size: artifact.size,
                sha256: artifact.sha256.clone(),
            })
        }
        None => None,
    };
    Ok((
        NeptuneUpdateInfo {
            version: metadata.version,
            build: metadata.build,
        },
        verified,
    ))
}

fn validate_signature_schema(signature: &UpdateSignature) -> ResultType<()> {
    if signature.schema_version != SIGNATURE_SCHEMA_VERSION {
        return Err(anyhow!("unsupported update signature schema version"));
    }
    if signature.algorithm != SIGNATURE_ALGORITHM {
        return Err(anyhow!("unsupported update signature algorithm"));
    }
    Ok(())
}

fn decode_signature(encoded: &str) -> ResultType<Signature> {
    let decoded = STANDARD
        .decode(encoded)
        .context("invalid update signature base64")?;
    if decoded.len() != 64 || STANDARD.encode(&decoded) != encoded {
        return Err(anyhow!("invalid update signature length or encoding"));
    }
    let mut signature = [0u8; 64];
    signature.copy_from_slice(&decoded);
    Signature::from_bytes(&signature).map_err(|_| anyhow!("invalid update signature bytes"))
}

fn verify_metadata_signature(
    metadata_bytes: &[u8],
    signature: &Signature,
    trusted_key: &TrustedUpdateKey,
) -> ResultType<()> {
    init_sodiumoxide()?;
    let mut signed_bytes =
        Vec::with_capacity(UPDATE_METADATA_SIGNATURE_CONTEXT.len() + metadata_bytes.len());
    signed_bytes.extend_from_slice(UPDATE_METADATA_SIGNATURE_CONTEXT);
    signed_bytes.extend_from_slice(metadata_bytes);
    if !verify_detached(signature, &signed_bytes, &PublicKey(trusted_key.public_key)) {
        return Err(anyhow!("invalid update metadata signature"));
    }
    Ok(())
}

fn init_sodiumoxide() -> ResultType<()> {
    static INIT: OnceLock<Result<(), String>> = OnceLock::new();
    let result = INIT.get_or_init(|| {
        sodiumoxide::init().map_err(|_| "failed to initialize sodiumoxide".to_string())
    });
    match result {
        Ok(()) => Ok(()),
        Err(err) => Err(anyhow!(err.clone())),
    }
}

fn validate_metadata(
    metadata: &UpdateMetadata,
    signature: &UpdateSignature,
    options: &VerificationOptions<'_>,
) -> ResultType<()> {
    if metadata.schema_version != METADATA_SCHEMA_VERSION {
        return Err(anyhow!("unsupported update metadata schema version"));
    }
    if metadata.signature_key_id != signature.key_id {
        return Err(anyhow!("update metadata signature key id mismatch"));
    }
    if metadata.app != UPDATE_APP {
        return Err(anyhow!("update metadata app mismatch"));
    }
    if metadata.package_id != options.expected_package_id {
        return Err(anyhow!("update metadata package id is not allowed"));
    }
    if options.requirements.expected_version != metadata.version {
        return Err(anyhow!("update metadata version mismatch"));
    }
    if options.requirements.expected_release_id != metadata.release_id {
        return Err(anyhow!("update metadata release id mismatch"));
    }
    for artifact in &metadata.artifacts {
        validate_artifact_file_name(&artifact.file_name)?;
    }
    Ok(())
}

fn select_artifact<'a>(
    metadata: &'a UpdateMetadata,
    query: &UpdateArtifactQuery<'_>,
) -> ResultType<&'a UpdateArtifact> {
    let mut matches = metadata.artifacts.iter().filter(|artifact| {
        artifact.platform == query.platform
            && artifact.arch == query.arch
            && artifact.format == query.format
    });
    let artifact = matches
        .next()
        .ok_or_else(|| anyhow!("matching update artifact not found"))?;
    if matches.next().is_some() {
        return Err(anyhow!("multiple matching update artifacts found"));
    }
    Ok(artifact)
}

#[cfg(target_os = "macos")]
#[cfg(test)]
#[path = "update_metadata_tests.rs"]
mod tests;
