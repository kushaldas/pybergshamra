//! Digital signature verification and creation.

use pyo3::exceptions::PyTypeError;
use pyo3::prelude::*;
use pyo3::pybacked::{PyBackedBytes, PyBackedStr};
use pyo3::types::{PyAny, PyDict};
use std::borrow::Cow;
use std::collections::HashMap;
use std::sync::mpsc::{self, Receiver, SyncSender, TrySendError};
use std::sync::Mutex;
use std::thread::JoinHandle;

use crate::errors::to_pyerr;
use crate::keys::KeysManager;
use bergshamra_dsig::{
    context::DsigContext as RustDsigContext, verify::VerifiedKeyInfo as RustVerifiedKeyInfo,
    verify::VerifiedReference as RustVerifiedReference, verify::VerifyResult as RustVerifyResult,
};

// ---------------------------------------------------------------------------
// VerifiedReference
// ---------------------------------------------------------------------------

/// Metadata about a single verified `<Reference>`.
#[pyclass(name = "VerifiedReference")]
#[derive(Clone)]
pub struct VerifiedReference {
    uri: String,
    resolved_node_id: Option<usize>,
    digest_verified: bool,
}

#[pymethods]
impl VerifiedReference {
    /// The URI attribute from the `<Reference>` element.
    #[getter]
    fn uri(&self) -> &str {
        &self.uri
    }

    /// The resolved target node ID (if a same-document reference).
    #[getter]
    fn resolved_node_id(&self) -> Option<usize> {
        self.resolved_node_id
    }

    /// Whether this reference's digest was cryptographically verified.
    ///
    /// `False` for references that the engine could not check itself (e.g.
    /// `cid:` MIME attachments in WS-Security); the caller must verify those
    /// out of band before trusting the signature.
    #[getter]
    fn digest_verified(&self) -> bool {
        self.digest_verified
    }

    fn __repr__(&self) -> String {
        match self.resolved_node_id {
            Some(nid) => format!(
                "VerifiedReference(uri='{}', node_id={}, digest_verified={})",
                self.uri, nid, self.digest_verified
            ),
            None => format!(
                "VerifiedReference(uri='{}', digest_verified={})",
                self.uri, self.digest_verified
            ),
        }
    }
}

impl From<&RustVerifiedReference> for VerifiedReference {
    fn from(r: &RustVerifiedReference) -> Self {
        VerifiedReference {
            uri: r.uri.clone(),
            resolved_node_id: r.resolved_node.map(|nid| nid.index()),
            digest_verified: r.digest_verified,
        }
    }
}

// ---------------------------------------------------------------------------
// VerifiedKeyInfo
// ---------------------------------------------------------------------------

/// Information about the key used for verification.
#[pyclass(name = "VerifiedKeyInfo")]
#[derive(Clone)]
pub struct VerifiedKeyInfo {
    algorithm: String,
    key_name: Option<String>,
    x509_chain_data: Vec<Vec<u8>>,
}

#[pymethods]
impl VerifiedKeyInfo {
    /// Algorithm name (e.g. "RSA", "EC-P256", "HMAC").
    #[getter]
    fn algorithm(&self) -> &str {
        &self.algorithm
    }

    /// Key name (if resolved by name from KeysManager).
    #[getter]
    fn key_name(&self) -> Option<&str> {
        self.key_name.as_deref()
    }

    /// DER-encoded X.509 certificate chain (leaf first).
    #[getter]
    fn x509_chain<'py>(&self, py: Python<'py>) -> Vec<Bound<'py, pyo3::types::PyBytes>> {
        self.x509_chain_data
            .iter()
            .map(|der| pyo3::types::PyBytes::new(py, der))
            .collect()
    }

    fn __repr__(&self) -> String {
        format!(
            "VerifiedKeyInfo(algorithm='{}', key_name={:?})",
            self.algorithm, self.key_name
        )
    }
}

impl From<&RustVerifiedKeyInfo> for VerifiedKeyInfo {
    fn from(ki: &RustVerifiedKeyInfo) -> Self {
        VerifiedKeyInfo {
            algorithm: ki.algorithm.clone(),
            key_name: ki.key_name.clone(),
            x509_chain_data: ki.x509_chain.clone(),
        }
    }
}

// ---------------------------------------------------------------------------
// VerifyResult
// ---------------------------------------------------------------------------

/// Result of signature verification.
///
/// Use ``bool(result)`` to check signature validity. If your application needs
/// every reference digest computed locally, also require
/// ``all_reference_digests_verified``.
#[pyclass(name = "VerifyResult")]
#[derive(Clone)]
pub struct VerifyResult {
    valid: bool,
    reason: Option<String>,
    references_data: Option<Vec<VerifiedReference>>,
    key_info_data: Option<VerifiedKeyInfo>,
    signature_node_id_val: Option<usize>,
}

#[pymethods]
impl VerifyResult {
    /// Whether the signature is valid.
    #[getter]
    fn is_valid(&self) -> bool {
        self.valid
    }

    /// The reason for invalidity, or None if valid.
    #[getter]
    fn reason(&self) -> Option<&str> {
        self.reason.as_deref()
    }

    /// The verified references, or None if invalid.
    #[getter]
    fn references(&self) -> Option<Vec<VerifiedReference>> {
        self.references_data.clone()
    }

    /// Information about the verification key, or None if invalid.
    #[getter]
    fn key_info(&self) -> Option<VerifiedKeyInfo> {
        self.key_info_data.clone()
    }

    /// The node ID of the `<Signature>` element, or None if invalid.
    #[getter]
    fn signature_node_id(&self) -> Option<usize> {
        self.signature_node_id_val
    }

    /// Whether the signature is valid but at least one `<Reference>` digest was
    /// **not** computed and verified locally (e.g. a `cid:` WS-Security MIME
    /// attachment). Such references must be verified out of band before the
    /// signature can be trusted. Always ``False`` for an invalid result.
    #[getter]
    fn has_unverified_references(&self) -> bool {
        self.valid
            && self
                .references_data
                .as_ref()
                .is_some_and(|refs| refs.iter().any(|r| !r.digest_verified))
    }

    /// Whether the signature is valid, has at least one `<Reference>`, and
    /// **every** reference digest was computed and verified locally. Returns
    /// ``False`` for an invalid result and for a valid result with no
    /// references (which provides no local digest coverage).
    #[getter]
    fn all_reference_digests_verified(&self) -> bool {
        self.valid
            && self
                .references_data
                .as_ref()
                .is_some_and(|refs| !refs.is_empty() && refs.iter().all(|r| r.digest_verified))
    }

    fn __bool__(&self) -> bool {
        self.valid
    }

    fn __repr__(&self) -> String {
        if self.valid {
            format!(
                "VerifyResult(valid=True, refs={}, sig_node={:?})",
                self.references_data.as_ref().map_or(0, |r| r.len()),
                self.signature_node_id_val,
            )
        } else {
            format!(
                "VerifyResult(valid=False, reason='{}')",
                self.reason.as_deref().unwrap_or("unknown"),
            )
        }
    }
}

impl From<RustVerifyResult> for VerifyResult {
    fn from(r: RustVerifyResult) -> Self {
        match r {
            RustVerifyResult::Valid {
                signature_node,
                references,
                key_info,
            } => VerifyResult {
                valid: true,
                reason: None,
                references_data: Some(references.iter().map(VerifiedReference::from).collect()),
                key_info_data: Some(VerifiedKeyInfo::from(&key_info)),
                signature_node_id_val: Some(signature_node.index()),
            },
            RustVerifyResult::Invalid { reason } => VerifyResult {
                valid: false,
                reason: Some(reason),
                references_data: None,
                key_info_data: None,
                signature_node_id_val: None,
            },
        }
    }
}

// ---------------------------------------------------------------------------
// DsigContext
// ---------------------------------------------------------------------------

/// Context for XML Digital Signature operations.
///
/// Holds configuration and a KeysManager. Build one, set properties,
/// then call ``verify()`` or ``sign()``.
#[pyclass(name = "DsigContext")]
pub struct DsigContext {
    keys_manager: KeysManager,
    id_attrs: Vec<String>,
    url_maps: Vec<(String, String)>,
    hmac_min_out_len: usize,
    debug: bool,
    base_dir: Option<String>,
    insecure: bool,
    verify_keys: bool,
    verification_time: Option<String>,
    skip_time_checks: bool,
    enabled_key_data_x509: bool,
    trusted_keys_only: bool,
    strict_verification: bool,
    require_reference_digests: bool,
    /// Which Rust constructor `to_rust()` starts from. When `true` the context
    /// is built from the secure-by-default `RustDsigContext::new()`, so any
    /// security defaults upstream sets beyond the fields modelled here are
    /// inherited; otherwise it starts from `new_permissive()`.
    base_secure: bool,
    hsm_signer: Option<std::sync::Arc<dyn kryptering::traits::Signer>>,
    hsm_verifier: Option<std::sync::Arc<dyn kryptering::traits::Verifier>>,
}

impl DsigContext {
    fn from_security_defaults(
        keys_manager: &KeysManager,
        secure_defaults: bool,
        trusted_keys_only: Option<bool>,
        strict_verification: Option<bool>,
        hmac_min_out_len: Option<usize>,
        require_reference_digests: Option<bool>,
    ) -> PyResult<Self> {
        let mgr_guard = keys_manager
            .inner
            .lock()
            .map_err(|e| pyo3::exceptions::PyRuntimeError::new_err(e.to_string()))?;
        let rust_ctx = if secure_defaults {
            RustDsigContext::new(mgr_guard.clone())
        } else {
            RustDsigContext::new_permissive(mgr_guard.clone())
        };

        Ok(DsigContext {
            keys_manager: keys_manager.clone(),
            id_attrs: Vec::new(),
            url_maps: Vec::new(),
            hmac_min_out_len: hmac_min_out_len.unwrap_or(rust_ctx.hmac_min_out_len),
            debug: rust_ctx.debug,
            base_dir: rust_ctx.base_dir.clone(),
            insecure: rust_ctx.insecure,
            verify_keys: rust_ctx.verify_keys,
            verification_time: rust_ctx.verification_time.clone(),
            skip_time_checks: rust_ctx.skip_time_checks,
            enabled_key_data_x509: rust_ctx.enabled_key_data_x509,
            trusted_keys_only: trusted_keys_only.unwrap_or(rust_ctx.trusted_keys_only),
            strict_verification: strict_verification.unwrap_or(rust_ctx.strict_verification),
            require_reference_digests: require_reference_digests
                .unwrap_or(rust_ctx.require_reference_digests),
            base_secure: secure_defaults,
            hsm_signer: None,
            hsm_verifier: None,
        })
    }

    /// Build the Rust DsigContext from Python-side state.
    fn to_rust(&self) -> PyResult<RustDsigContext> {
        let mgr_guard = self
            .keys_manager
            .inner
            .lock()
            .map_err(|e| pyo3::exceptions::PyRuntimeError::new_err(e.to_string()))?;
        // Start from the same base constructor the Python profile selected, so
        // any upstream defaults not modelled as explicit fields below are
        // preserved rather than silently reset to the permissive baseline.
        let mut ctx = if self.base_secure {
            RustDsigContext::new(mgr_guard.clone())
        } else {
            RustDsigContext::new_permissive(mgr_guard.clone())
        };
        for attr in &self.id_attrs {
            ctx.add_id_attr(attr);
        }
        for (url, path) in &self.url_maps {
            ctx.add_url_map(url, path);
        }
        ctx.hmac_min_out_len = self.hmac_min_out_len;
        ctx.debug = self.debug;
        ctx.base_dir = self.base_dir.clone();
        ctx.insecure = self.insecure;
        ctx.verify_keys = self.verify_keys;
        ctx.verification_time = self.verification_time.clone();
        ctx.skip_time_checks = self.skip_time_checks;
        ctx.enabled_key_data_x509 = self.enabled_key_data_x509;
        ctx.trusted_keys_only = self.trusted_keys_only;
        ctx.strict_verification = self.strict_verification;
        ctx.require_reference_digests = self.require_reference_digests;
        if let Some(signer) = &self.hsm_signer {
            ctx.hsm_signer = Some(Box::new(crate::hsm::SharedSigner(signer.clone())));
        }
        if let Some(verifier) = &self.hsm_verifier {
            ctx.hsm_verifier = Some(Box::new(crate::hsm::SharedVerifier(verifier.clone())));
        }
        Ok(ctx)
    }
}

#[pymethods]
impl DsigContext {
    #[new]
    #[pyo3(signature = (keys_manager, *, secure_defaults=true, trusted_keys_only=None, strict_verification=None, hmac_min_out_len=None, require_reference_digests=None))]
    fn new(
        keys_manager: &KeysManager,
        secure_defaults: bool,
        trusted_keys_only: Option<bool>,
        strict_verification: Option<bool>,
        hmac_min_out_len: Option<usize>,
        require_reference_digests: Option<bool>,
    ) -> PyResult<Self> {
        DsigContext::from_security_defaults(
            keys_manager,
            secure_defaults,
            trusted_keys_only,
            strict_verification,
            hmac_min_out_len,
            require_reference_digests,
        )
    }

    /// Build a secure-by-default context, equivalent to Rust
    /// ``DsigContext::new()``: ``trusted_keys_only=True``,
    /// ``strict_verification=True``, ``hmac_min_out_len=160``, and any other
    /// secure defaults upstream sets (``to_rust()`` starts from
    /// ``RustDsigContext::new()``). Recommended for federated-identity / SAML.
    #[staticmethod]
    fn secure(keys_manager: &KeysManager) -> PyResult<Self> {
        DsigContext::from_security_defaults(keys_manager, true, None, None, None, None)
    }

    /// Build a permissive context (mirrors Rust ``DsigContext::new_permissive()``):
    /// standard W3C behaviour with inline ``KeyInfo`` extraction enabled while
    /// still requiring local reference-digest coverage.
    /// Prefer ``DsigContext(manager, secure_defaults=False)`` when constructing
    /// permissive contexts from Python code so the opt-out is explicit.
    #[staticmethod]
    fn permissive(keys_manager: &KeysManager) -> PyResult<Self> {
        DsigContext::from_security_defaults(keys_manager, false, None, None, None, None)
    }

    /// Use an HSM-backed signer (PKCS#11) for the signing operation.
    fn set_hsm_signer(&mut self, signer: &crate::hsm::Pkcs11Signer) {
        self.hsm_signer = Some(signer.arc());
    }

    /// Use an HSM-backed verifier (PKCS#11) for the verification operation.
    fn set_hsm_verifier(&mut self, verifier: &crate::hsm::Pkcs11Verifier) {
        self.hsm_verifier = Some(verifier.arc());
    }

    /// Debug mode: print pre-digest and pre-signature data to stderr.
    #[getter]
    fn debug(&self) -> bool {
        self.debug
    }
    #[setter]
    fn set_debug(&mut self, v: bool) {
        self.debug = v;
    }

    /// Insecure mode: skip certificate validation.
    #[getter]
    fn insecure(&self) -> bool {
        self.insecure
    }
    #[setter]
    fn set_insecure(&mut self, v: bool) {
        self.insecure = v;
    }

    /// Whether to validate certificates for keys loaded from files.
    #[getter]
    fn verify_keys(&self) -> bool {
        self.verify_keys
    }
    #[setter]
    fn set_verify_keys(&mut self, v: bool) {
        self.verify_keys = v;
    }

    /// Verification time override (format: "YYYY-MM-DD+HH:MM:SS").
    #[getter]
    fn verification_time(&self) -> Option<&str> {
        self.verification_time.as_deref()
    }
    #[setter]
    fn set_verification_time(&mut self, v: Option<String>) {
        self.verification_time = v;
    }

    /// Skip X.509 time checks (NotBefore/NotAfter).
    #[getter]
    fn skip_time_checks(&self) -> bool {
        self.skip_time_checks
    }
    #[setter]
    fn set_skip_time_checks(&mut self, v: bool) {
        self.skip_time_checks = v;
    }

    /// Whether --enabled-key-data includes x509.
    #[getter]
    fn enabled_key_data_x509(&self) -> bool {
        self.enabled_key_data_x509
    }
    #[setter]
    fn set_enabled_key_data_x509(&mut self, v: bool) {
        self.enabled_key_data_x509 = v;
    }

    /// Only use pre-configured keys, skip inline KeyInfo extraction.
    #[getter]
    fn trusted_keys_only(&self) -> bool {
        self.trusted_keys_only
    }
    #[setter]
    fn set_trusted_keys_only(&mut self, v: bool) {
        self.trusted_keys_only = v;
    }

    /// Enforce strict reference target validation (anti-XSW).
    #[getter]
    fn strict_verification(&self) -> bool {
        self.strict_verification
    }
    #[setter]
    fn set_strict_verification(&mut self, v: bool) {
        self.strict_verification = v;
    }

    /// Minimum HMAC output length in bits (0 = spec default).
    #[getter]
    fn hmac_min_out_len(&self) -> usize {
        self.hmac_min_out_len
    }
    #[setter]
    fn set_hmac_min_out_len(&mut self, v: usize) {
        self.hmac_min_out_len = v;
    }

    /// Require at least one Reference and require every Reference digest to be
    /// verified locally for validity.
    #[getter]
    fn require_reference_digests(&self) -> bool {
        self.require_reference_digests
    }
    #[setter]
    fn set_require_reference_digests(&mut self, v: bool) {
        self.require_reference_digests = v;
    }

    /// Base directory for resolving relative external URIs.
    #[getter]
    fn base_dir(&self) -> Option<&str> {
        self.base_dir.as_deref()
    }
    #[setter]
    fn set_base_dir(&mut self, v: Option<String>) {
        self.base_dir = v;
    }

    /// Register an additional ID attribute name.
    fn add_id_attr(&mut self, name: &str) {
        self.id_attrs.push(name.to_owned());
    }

    /// Map a URL to a local file path for external URI resolution.
    fn add_url_map(&mut self, url: &str, file_path: &str) {
        self.url_maps.push((url.to_owned(), file_path.to_owned()));
    }
}

// ---------------------------------------------------------------------------
// Module-level functions
// ---------------------------------------------------------------------------

/// Owned XML received from a pyuppsala document: a `bytes` buffer when the
/// document offers one (one copy out of the native serializer, no Python
/// `str` decode/encode round trip for multi-megabyte documents), otherwise a
/// `str`. Both forms are `Send`, so they cross the detached-GIL boundary.
enum DocumentXml {
    Bytes(PyBackedBytes),
    Str(PyBackedStr),
    Text(String),
}

impl DocumentXml {
    fn as_str(&self) -> Result<&str, bergshamra_core::Error> {
        match self {
            DocumentXml::Bytes(bytes) => std::str::from_utf8(bytes).map_err(|e| {
                bergshamra_core::Error::XmlParse(format!("document bytes are not UTF-8: {e}"))
            }),
            DocumentXml::Str(s) => Ok(s),
            DocumentXml::Text(text) => Ok(text),
        }
    }
}

/// Try to obtain the unmutated zero-copy raw source buffer from a `pyuppsala.Document`.
fn try_raw_document_xml(document: &Bound<'_, PyAny>) -> PyResult<Option<DocumentXml>> {
    let Ok(raw_fn) = document.getattr("_raw_source_bytes") else {
        return Ok(None);
    };
    if !raw_fn.is_callable() {
        return Ok(None);
    }
    let obj = raw_fn.call0()?;
    if obj.is_none() {
        return Ok(None);
    }
    if let Ok(bytes) = obj.extract::<PyBackedBytes>() {
        return Ok(Some(DocumentXml::Bytes(bytes)));
    }
    if let Ok(text) = obj.extract::<PyBackedStr>() {
        return Ok(Some(DocumentXml::Str(text)));
    }
    Ok(None)
}

const DIGEST_CHANNEL_SLOTS: usize = 8;

struct DigestChannelState {
    tx: Option<SyncSender<PyBackedBytes>>,
    done_rx: Receiver<PyBackedBytes>,
}

/// Internal callable passed to `pyuppsala.Document._stream_c14n` that forwards
/// zero-copy `PyBackedBytes` chunks to a background SHA-NI thread and recycles
/// finished handles back to the Python thread so `Py_DECREF` always executes
/// while the GIL is already held (zero extra memcpy, zero off-thread GIL
/// contention).
#[pyclass(name = "_DigestChannelSink")]
struct DigestChannelSink {
    state: Mutex<DigestChannelState>,
}

#[pymethods]
impl DigestChannelSink {
    fn __call__(&self, py: Python<'_>, chunk: PyBackedBytes) -> PyResult<()> {
        let sender = {
            let guard = self
                .state
                .lock()
                .map_err(|e| pyo3::exceptions::PyRuntimeError::new_err(e.to_string()))?;
            // Drain and drop already-hashed PyBackedBytes while we hold the GIL.
            while guard.done_rx.try_recv().is_ok() {}
            guard.tx.clone()
        };
        if let Some(tx) = sender {
            match tx.try_send(chunk) {
                Ok(()) => {}
                Err(TrySendError::Full(chunk)) => {
                    // Never block while holding the GIL.
                    py.detach(move || {
                        let _ = tx.send(chunk);
                    });
                }
                Err(TrySendError::Disconnected(_)) => {}
            }
        }
        Ok(())
    }
}

struct DigestScanOutput {
    digest: Vec<u8>,
    root_id_matched: bool,
    duplicate_id: Option<String>,
}

type DigestWorkerHandle = JoinHandle<Result<DigestScanOutput, bergshamra_core::Error>>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum C14nScanState {
    Text,
    TagOpen,
    InEndTag,
    InPi { prev_qmark: bool },
    InBang { dashes: u8 },
    InComment { dashes: u8 },
    InStartTagName,
    InTagWs,
    InAttrName,
    BeforeAttrEq,
    BeforeAttrQuote { capture: bool },
    InAttrValue { quote: u8, capture: bool },
}

/// Streaming C14N tag/attribute scanner that enforces Bergshamra's exact
/// namespace-independent, per-element ID validation (ADR 0014) across arbitrary
/// chunk boundaries while overlapping with digest hashing on the worker thread.
///
/// Unlike `uppsala::Document::stream_c14n`'s built-in ID tracker, this scanner:
/// - Matches registered ID attribute local names regardless of namespace prefix
///   (e.g., `wsu:Id="x"` or `w:Id="x"` collides with `ID="x"` on another element).
/// - Permits same-element ID aliases (`<Root ID="x" Id="x">` or `ID="x" w:Id="x"`).
/// - Detects collisions between any streamed element and `initial_ids` (IDs
///   collected from the skipped `<ds:Signature>` subtree).
struct C14nIdScanner {
    state: C14nScanState,
    elem_counter: u64,
    attr_name: Vec<u8>,
    attr_val: Vec<u8>,
    seen_ids: HashMap<String, u64>,
    expected_root_id: Option<String>,
    root_id_matched: bool,
    duplicate_id: Option<String>,
}

impl C14nIdScanner {
    fn new(initial_ids: Vec<String>, expected_root_id: Option<String>) -> Self {
        let mut seen_ids = HashMap::with_capacity(initial_ids.len());
        // Element index 0 is reserved for IDs inside the skipped <ds:Signature>,
        // so any collision with a streamed element (indices >= 1) is rejected.
        for id in initial_ids {
            seen_ids.insert(id, 0);
        }
        Self {
            state: C14nScanState::Text,
            elem_counter: 0,
            attr_name: Vec::with_capacity(32),
            attr_val: Vec::with_capacity(64),
            seen_ids,
            expected_root_id,
            root_id_matched: false,
            duplicate_id: None,
        }
    }

    fn feed(&mut self, bytes: &[u8], matcher: &bergshamra_xml::document::IdAttrMatcher<'_>) {
        // Once a duplicate ID is found and we are past the root element, we no
        // longer need to scan remaining chunks (the caller will report the error).
        if self.duplicate_id.is_some() && self.elem_counter > 1 {
            return;
        }
        let mut i = 0;
        while i < bytes.len() {
            match self.state {
                C14nScanState::Text => {
                    if let Some(rel) = bytes[i..].iter().position(|&b| b == b'<') {
                        i += rel + 1;
                        self.state = C14nScanState::TagOpen;
                    } else {
                        break;
                    }
                }
                C14nScanState::TagOpen => {
                    let b = bytes[i];
                    i += 1;
                    match b {
                        b'/' => self.state = C14nScanState::InEndTag,
                        b'?' => self.state = C14nScanState::InPi { prev_qmark: false },
                        b'!' => self.state = C14nScanState::InBang { dashes: 0 },
                        _ => {
                            self.elem_counter += 1;
                            self.state = C14nScanState::InStartTagName;
                        }
                    }
                }
                C14nScanState::InEndTag => {
                    if let Some(rel) = bytes[i..].iter().position(|&b| b == b'>') {
                        i += rel + 1;
                        self.state = C14nScanState::Text;
                    } else {
                        break;
                    }
                }
                C14nScanState::InPi { prev_qmark } => {
                    let b = bytes[i];
                    i += 1;
                    if prev_qmark && b == b'>' {
                        self.state = C14nScanState::Text;
                    } else {
                        self.state = C14nScanState::InPi {
                            prev_qmark: b == b'?',
                        };
                    }
                }
                C14nScanState::InBang { dashes } => {
                    let b = bytes[i];
                    i += 1;
                    if b == b'-' {
                        if dashes == 1 {
                            self.state = C14nScanState::InComment { dashes: 0 };
                        } else {
                            self.state = C14nScanState::InBang { dashes: 1 };
                        }
                    } else if b == b'>' {
                        self.state = C14nScanState::Text;
                    } else {
                        self.state = C14nScanState::InEndTag;
                    }
                }
                C14nScanState::InComment { dashes } => {
                    let b = bytes[i];
                    i += 1;
                    if b == b'-' {
                        self.state = C14nScanState::InComment {
                            dashes: dashes.saturating_add(1),
                        };
                    } else if b == b'>' && dashes >= 2 {
                        self.state = C14nScanState::Text;
                    } else {
                        self.state = C14nScanState::InComment { dashes: 0 };
                    }
                }
                C14nScanState::InStartTagName => {
                    if let Some(rel) = bytes[i..]
                        .iter()
                        .position(|&b| matches!(b, b' ' | b'\t' | b'\r' | b'\n' | b'>' | b'/'))
                    {
                        let delim = bytes[i + rel];
                        i += rel + 1;
                        self.state = if delim == b'>' {
                            C14nScanState::Text
                        } else {
                            C14nScanState::InTagWs
                        };
                    } else {
                        break;
                    }
                }
                C14nScanState::InTagWs => {
                    let b = bytes[i];
                    i += 1;
                    match b {
                        b' ' | b'\t' | b'\r' | b'\n' | b'/' => {}
                        b'>' => self.state = C14nScanState::Text,
                        _ => {
                            self.attr_name.clear();
                            self.attr_name.push(b);
                            self.state = C14nScanState::InAttrName;
                        }
                    }
                }
                C14nScanState::InAttrName => {
                    if let Some(rel) = bytes[i..]
                        .iter()
                        .position(|&b| matches!(b, b'=' | b' ' | b'\t' | b'\r' | b'\n' | b'>'))
                    {
                        self.attr_name.extend_from_slice(&bytes[i..i + rel]);
                        let delim = bytes[i + rel];
                        i += rel + 1;
                        match delim {
                            b'=' => {
                                let capture = is_matching_id_attr(matcher, &self.attr_name);
                                self.state = C14nScanState::BeforeAttrQuote { capture };
                            }
                            b'>' => self.state = C14nScanState::Text,
                            _ => self.state = C14nScanState::BeforeAttrEq,
                        }
                    } else {
                        self.attr_name.extend_from_slice(&bytes[i..]);
                        break;
                    }
                }
                C14nScanState::BeforeAttrEq => {
                    let b = bytes[i];
                    i += 1;
                    if b == b'=' {
                        let capture = is_matching_id_attr(matcher, &self.attr_name);
                        self.state = C14nScanState::BeforeAttrQuote { capture };
                    } else if b == b'>' {
                        self.state = C14nScanState::Text;
                    }
                }
                C14nScanState::BeforeAttrQuote { capture } => {
                    let b = bytes[i];
                    i += 1;
                    if b == b'"' || b == b'\'' {
                        if capture {
                            self.attr_val.clear();
                        }
                        self.state = C14nScanState::InAttrValue { quote: b, capture };
                    } else if b == b'>' {
                        self.state = C14nScanState::Text;
                    }
                }
                C14nScanState::InAttrValue { quote, capture } => {
                    if let Some(rel) = bytes[i..].iter().position(|&b| b == quote) {
                        if capture {
                            self.attr_val.extend_from_slice(&bytes[i..i + rel]);
                            self.record_captured_id();
                        }
                        i += rel + 1;
                        self.state = C14nScanState::InTagWs;
                    } else {
                        if capture {
                            self.attr_val.extend_from_slice(&bytes[i..]);
                        }
                        break;
                    }
                }
            }
        }
    }

    fn record_captured_id(&mut self) {
        let Ok(raw) = std::str::from_utf8(&self.attr_val) else {
            return;
        };
        let val = unescape_xml_attr(raw);
        if self.elem_counter == 1 && self.expected_root_id.as_deref() == Some(val.as_ref()) {
            self.root_id_matched = true;
        }
        if self.duplicate_id.is_none() {
            match self.seen_ids.get(val.as_ref()) {
                Some(&existing) if existing == self.elem_counter => {}
                Some(_) => {
                    self.duplicate_id = Some(val.into_owned());
                }
                None => {
                    self.seen_ids.insert(val.into_owned(), self.elem_counter);
                }
            }
        }
    }

    fn finish(self) -> (bool, Option<String>) {
        (self.root_id_matched, self.duplicate_id)
    }
}

fn is_matching_id_attr(
    matcher: &bergshamra_xml::document::IdAttrMatcher<'_>,
    raw_qname: &[u8],
) -> bool {
    let Ok(qname) = std::str::from_utf8(raw_qname) else {
        return false;
    };
    if qname == "xmlns" || qname.starts_with("xmlns:") {
        return false;
    }
    match qname.rsplit_once(':') {
        Some(("xml", "id")) => true,
        Some((_, local)) => matcher.matches_local(local),
        None => matcher.matches_local(qname),
    }
}

fn unescape_xml_attr(raw: &str) -> Cow<'_, str> {
    if !raw.contains('&') {
        return Cow::Borrowed(raw);
    }
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    while let Some(amp) = rest.find('&') {
        out.push_str(&rest[..amp]);
        let after_amp = &rest[amp + 1..];
        if let Some(semi) = after_amp.find(';') {
            let entity = &after_amp[..semi];
            let decoded = match entity {
                "amp" => Some('&'),
                "lt" => Some('<'),
                "gt" => Some('>'),
                "quot" => Some('"'),
                "apos" => Some('\''),
                _ if entity.starts_with("#x") || entity.starts_with("#X") => {
                    u32::from_str_radix(&entity[2..], 16)
                        .ok()
                        .and_then(char::from_u32)
                }
                _ if entity.starts_with('#') => {
                    entity[1..].parse::<u32>().ok().and_then(char::from_u32)
                }
                _ => None,
            };
            if let Some(ch) = decoded {
                out.push(ch);
            } else {
                out.push('&');
                out.push_str(entity);
                out.push(';');
            }
            rest = &after_amp[semi + 1..];
        } else {
            out.push_str(&rest[amp..]);
            return Cow::Owned(out);
        }
    }
    out.push_str(rest);
    Cow::Owned(out)
}

/// Spawn a background digest worker consuming zero-copy `PyBackedBytes` chunks
/// from [`DigestChannelSink`], validating IDs with Bergshamra's exact matcher,
/// and returning finished handles for on-GIL drop.
fn spawn_digest_channel(
    py: Python<'_>,
    digest_uri: &str,
    id_attrs: Vec<String>,
    initial_ids: Vec<String>,
    expected_root_id: Option<String>,
) -> PyResult<(Py<DigestChannelSink>, DigestWorkerHandle)> {
    let mut digest_ctx =
        bergshamra_crypto::digest::DigestContext::from_uri(digest_uri).map_err(to_pyerr)?;
    let (tx, rx) = mpsc::sync_channel::<PyBackedBytes>(DIGEST_CHANNEL_SLOTS);
    let (done_tx, done_rx) = mpsc::sync_channel::<PyBackedBytes>(DIGEST_CHANNEL_SLOTS + 4);
    let handle = std::thread::spawn(move || {
        let matcher =
            bergshamra_xml::document::IdAttrMatcher::new(id_attrs.iter().map(String::as_str));
        let mut scanner = C14nIdScanner::new(initial_ids, expected_root_id);
        while let Ok(chunk) = rx.recv() {
            digest_ctx.update(&chunk);
            scanner.feed(&chunk, &matcher);
            // Send back to the Python thread for on-GIL drop; if full, drop here.
            let _ = done_tx.try_send(chunk);
        }
        let digest = digest_ctx.finalize()?;
        let (root_id_matched, duplicate_id) = scanner.finish();
        Ok(DigestScanOutput {
            digest,
            root_id_matched,
            duplicate_id,
        })
    });
    let sink = Py::new(
        py,
        DigestChannelSink {
            state: Mutex::new(DigestChannelState {
                tx: Some(tx),
                done_rx,
            }),
        },
    )?;
    Ok((sink, handle))
}

fn finish_digest_channel(
    py: Python<'_>,
    sink: Py<DigestChannelSink>,
    handle: DigestWorkerHandle,
) -> PyResult<DigestScanOutput> {
    // Drop the sender so the worker exits its recv loop and finalizes.
    {
        let sink_ref = sink.borrow(py);
        let mut guard = sink_ref
            .state
            .lock()
            .map_err(|e| pyo3::exceptions::PyRuntimeError::new_err(e.to_string()))?;
        guard.tx = None;
    }
    let res = py
        .detach(move || {
            handle.join().map_err(|_| {
                bergshamra_core::Error::Crypto("digest worker thread panicked".into())
            })?
        })
        .map_err(to_pyerr);
    // Drain any remaining PyBackedBytes on-GIL before returning.
    if let Ok(guard) = sink.borrow(py).state.lock() {
        while guard.done_rx.try_recv().is_ok() {}
    }
    res
}

/// Serialize a pyuppsala document without accessing its Rust-owned internals.
fn document_xml(document: &Bound<'_, PyAny>) -> PyResult<DocumentXml> {
    let kwargs = PyDict::new(document.py());
    kwargs.set_item("include_doctype", true)?;
    if let Ok(to_bytes) = document.getattr("to_xml_bytes_with_options") {
        let bytes = to_bytes
            .call((), Some(&kwargs))?
            .extract::<PyBackedBytes>()
            .map_err(|_| {
                PyTypeError::new_err(
                    "pyuppsala.Document.to_xml_bytes_with_options() must return bytes",
                )
            })?;
        return Ok(DocumentXml::Bytes(bytes));
    }
    let to_xml = document
        .getattr("to_xml_with_options")
        .map_err(|_| PyTypeError::new_err("document must be a pyuppsala.Document"))?;
    to_xml
        .call((), Some(&kwargs))?
        .extract::<String>()
        .map(DocumentXml::Text)
        .map_err(|_| {
            PyTypeError::new_err("pyuppsala.Document.to_xml_with_options() must return str")
        })
}

/// Resolve pyuppsala's owned-XML replacement hook before starting a signer.
fn document_replace_hook<'py>(document: &Bound<'py, PyAny>) -> PyResult<Bound<'py, PyAny>> {
    document.getattr("_replace_xml").map_err(|_| {
        PyTypeError::new_err(
            "document must be a pyuppsala.Document with owned XML replacement support",
        )
    })
}

/// Replace a pyuppsala document using owned XML after successful signing.
fn replace_document(replace_xml: &Bound<'_, PyAny>, xml: &str) -> PyResult<()> {
    replace_xml.call1((xml,))?;
    Ok(())
}

/// Verify the first `<Signature>` (in document order) of a signed XML document.
/// Use ``verify_all()`` to check every signature in a multi-signature document.
///
/// Returns a VerifyResult. ``bool(result)`` reports signature validity; callers
/// that require every reference digest to be checked locally should also inspect
/// ``all_reference_digests_verified`` / ``has_unverified_references``.
#[pyfunction]
pub fn verify(py: Python<'_>, ctx: &DsigContext, xml: &str) -> PyResult<VerifyResult> {
    let rust_ctx = ctx.to_rust()?;
    // Release the GIL for the CPU-bound Rust work so other Python threads can
    // run concurrently (PyO3 lesson: cross the boundary once, work unlocked).
    let result = py
        .detach(move || bergshamra_dsig::verify::verify(&rust_ctx, xml))
        .map_err(to_pyerr)?;
    Ok(VerifyResult::from(result))
}

/// Return `true` when `document` exposes a non-`None` `doctype` attribute.
///
/// `pyuppsala.Document._stream_c14n` rejects documents carrying a DOCTYPE/DTD,
/// so callers skip the streaming fast path and fall back to Bergshamra's DOM
/// pipeline (preserving `document.doctype` across signing and verification).
fn document_has_doctype(document: &Bound<'_, PyAny>) -> bool {
    document
        .getattr("doctype")
        .ok()
        .is_some_and(|val| !val.is_none())
}

/// Return `true` when `document`'s root element is `<ds:Signature>` (in the
/// XML-DSig namespace), or when the root element cannot be inspected safely.
///
/// Mirrors `bergshamra_c14n::stream::inspect_enveloped_signature`: a root
/// `<ds:Signature>` is already the first signature in document order, so the
/// enveloped streaming fast path must not descend into it and select a nested
/// `<ds:Signature>`.
fn document_root_is_signature(document: &Bound<'_, PyAny>) -> bool {
    let Ok(root) = document.getattr("document_element") else {
        return true;
    };
    if root.is_none() {
        return true;
    }
    root.call_method1(
        "matches_name_ns",
        (
            bergshamra_core::ns::DSIG,
            bergshamra_core::ns::node::SIGNATURE,
        ),
    )
    .and_then(|val| val.extract::<bool>())
    .unwrap_or(true)
}

/// Translate canonicalization exceptions raised by `pyuppsala.Document._stream_c14n`
/// (such as `pyuppsala.XmlNamespaceError` for relative namespace URIs or
/// `ValueError` for unsupported DTD/C14N inputs) into `pybergshamra`'s
/// exception hierarchy (`BergshamraError`), while preserving existing
/// `BergshamraError` subclasses, `TypeError`, and non-`Exception`
/// `BaseException`s (e.g. `KeyboardInterrupt`).
fn translate_stream_c14n_err(py: Python<'_>, err: PyErr) -> PyErr {
    if err.is_instance_of::<crate::errors::BergshamraError>(py)
        || err.is_instance_of::<PyTypeError>(py)
        || !err.is_instance_of::<pyo3::exceptions::PyException>(py)
    {
        return err;
    }
    let detail = err.value(py).to_string();
    to_pyerr(bergshamra_core::Error::Canonicalization(detail))
}

/// Verify the first `<Signature>` in a pyuppsala Document through owned XML.
#[pyfunction]
pub fn verify_document(
    py: Python<'_>,
    ctx: &DsigContext,
    document: &Bound<'_, PyAny>,
) -> PyResult<VerifyResult> {
    let rust_ctx = ctx.to_rust()?;
    // Hold a shared per-document read guard across inspection and streaming
    // (or snapshot capture) so a concurrent document signer cannot splice a
    // new signature into the tree between inspection and C14N streaming.
    let read_guard = crate::doclock::acquire_read(py, document);

    // Fast path A: native streaming C14N directly from pyuppsala's live
    // CompactTree/Mutable arena (parallelized across cores for large docs,
    // overlapped with background SHA-NI thread — zero XML re-parse/serialize!).
    if !document_has_doctype(document) && !document_root_is_signature(document) {
        if let (Ok(inspect_fn), Ok(stream_fn)) = (
            document.getattr("_inspect_enveloped_signature"),
            document.getattr("_stream_c14n"),
        ) {
            if inspect_fn.is_callable() && stream_fn.is_callable() {
                let mut id_attrs: Vec<String> = vec![
                    "Id".to_owned(),
                    "ID".to_owned(),
                    "id".to_owned(),
                    "AssertionID".to_owned(),
                ];
                id_attrs.extend(ctx.id_attrs.iter().cloned());
                let inspected = inspect_fn.call1((id_attrs.clone(),))?;
                if !inspected.is_none() {
                    type InspectedSignature = (
                        usize,
                        usize,
                        Vec<String>,
                        Vec<(String, String)>,
                        bool,
                        String,
                    );
                    let (
                        root_node_idx,
                        sig_node_idx,
                        root_ids,
                        root_ns_decls,
                        root_has_xml_attrs,
                        sig_xml,
                    ): InspectedSignature = inspected.extract()?;
                    if let Some(plan) = bergshamra_dsig::verify::plan_enveloped_signature_fragment(
                        &rust_ctx,
                        &sig_xml,
                        root_node_idx,
                        sig_node_idx,
                        &root_ids,
                        &root_ns_decls,
                        root_has_xml_attrs,
                    ) {
                        let (sink, handle) = spawn_digest_channel(
                            py,
                            &plan.digest_uri,
                            id_attrs,
                            plan.sig_ids.clone(),
                            None,
                        )?;
                        let kwargs = PyDict::new(py);
                        kwargs.set_item("exclusive", plan.exclusive)?;
                        kwargs.set_item("with_comments", plan.emit_comments)?;
                        kwargs.set_item("include_top_level_misc", plan.include_top_level_misc)?;
                        kwargs.set_item("inclusive_prefixes", plan.inclusive_prefixes.clone())?;
                        kwargs.set_item("skip_node_index", sig_node_idx)?;
                        let stream_call = stream_fn.call((sink.clone_ref(py),), Some(&kwargs));
                        let digest_res = finish_digest_channel(py, sink, handle);
                        drop(read_guard);
                        let (_rns, _rmatch, _rxml, _stream_dup): (
                            Vec<(String, String)>,
                            bool,
                            bool,
                            Option<String>,
                        ) = stream_call
                            .map_err(|err| translate_stream_c14n_err(py, err))?
                            .extract()?;
                        let scan = digest_res?;
                        if let Some(dup) = scan.duplicate_id {
                            return Err(to_pyerr(bergshamra_core::Error::XmlStructure(format!(
                                "duplicate ID: {dup}"
                            ))));
                        }
                        let computed_digest = scan.digest;
                        let result = py
                            .detach(move || {
                                bergshamra_dsig::verify::verify_enveloped_signature_with_digest(
                                    &rust_ctx,
                                    &plan,
                                    &computed_digest,
                                )
                            })
                            .map_err(to_pyerr)?;
                        return Ok(VerifyResult::from(result));
                    }
                }
            }
        }
    }

    // Fast path B: unmutated parsed pyuppsala.Document already retains its
    // exact UTF-8 source buffer -> zero serialization, single-pass streaming verify!
    if let Some(raw_xml) = try_raw_document_xml(document)? {
        drop(read_guard);
        let result = py
            .detach(move || bergshamra_dsig::verify::verify(&rust_ctx, raw_xml.as_str()?))
            .map_err(to_pyerr)?;
        return Ok(VerifyResult::from(result));
    }

    // Fallback: owned XML handoff (still uses single-pass streaming verify).
    let xml = document_xml(document)?;
    drop(read_guard);
    let result = py
        .detach(move || bergshamra_dsig::verify::verify(&rust_ctx, xml.as_str()?))
        .map_err(to_pyerr)?;
    Ok(VerifyResult::from(result))
}

/// Verify **every** `<Signature>` element in the document, returning one
/// VerifyResult per signature in document order.
///
/// Enveloped SAML responses are commonly signed in more than one place (the
/// Response element and each Assertion). ``verify()`` reports only the first
/// signature, so a caller that must confirm a particular object is covered
/// could otherwise miss a valid signature that is not first in document order.
/// Each signature is verified independently; a per-signature failure is
/// reported as an invalid entry rather than aborting the whole call, so the
/// returned list may mix valid and invalid results.
///
/// Raises an error only for document-level failures (parse error, duplicate-ID
/// conflict, or no `<Signature>` element at all).
#[pyfunction]
pub fn verify_all(py: Python<'_>, ctx: &DsigContext, xml: &str) -> PyResult<Vec<VerifyResult>> {
    let rust_ctx = ctx.to_rust()?;
    // GIL released for the same reason as `verify`.
    let results = py
        .detach(move || bergshamra_dsig::verify::verify_all(&rust_ctx, xml))
        .map_err(to_pyerr)?;
    Ok(results.into_iter().map(VerifyResult::from).collect())
}

/// Verify every `<Signature>` in a pyuppsala Document through owned XML.
#[pyfunction]
pub fn verify_all_document(
    py: Python<'_>,
    ctx: &DsigContext,
    document: &Bound<'_, PyAny>,
) -> PyResult<Vec<VerifyResult>> {
    let rust_ctx = ctx.to_rust()?;
    let read_guard = crate::doclock::acquire_read(py, document);
    let xml = document_xml(document)?;
    drop(read_guard);
    let results = py
        .detach(move || bergshamra_dsig::verify::verify_all(&rust_ctx, xml.as_str()?))
        .map_err(to_pyerr)?;
    Ok(results.into_iter().map(VerifyResult::from).collect())
}

/// Sign an XML template and return the signed XML string.
///
/// The template must contain a `<Signature>` skeleton with
/// `<SignedInfo>`, `<Reference>`, etc.
#[pyfunction]
pub fn sign(py: Python<'_>, ctx: &DsigContext, template_xml: &str) -> PyResult<String> {
    let rust_ctx = ctx.to_rust()?;
    // GIL released: signing is CPU-bound Rust work (parse, C14N, digest, sign).
    py.detach(move || bergshamra_dsig::sign::sign(&rust_ctx, template_xml))
        .map_err(to_pyerr)
}

/// Sign an existing XML-DSig template in a pyuppsala Document through owned XML.
///
/// The document is mutated in place and must already contain empty
/// `<DigestValue>` and `<SignatureValue>` elements. pybergshamra's own
/// operations on the same document are serialized: a concurrent
/// ``sign_document`` / ``sign_enveloped_document`` call waits until this one
/// has updated the document. The caller must not mutate the document through
/// pyuppsala while the call is in progress.
#[pyfunction]
pub fn sign_document(
    py: Python<'_>,
    ctx: &DsigContext,
    document: &Bound<'_, PyAny>,
) -> PyResult<()> {
    // Hold the document for the whole snapshot/sign/update sequence; see
    // `doclock` for why two concurrent signers must not interleave.
    let _busy = crate::doclock::acquire(py, document);
    let xml = document_xml(document)?;
    let replace_xml = document_replace_hook(document)?;
    let rust_ctx = ctx.to_rust()?;
    let signed = py
        .detach(move || {
            let mut doc = uppsala::parse(xml.as_str()?)
                .map_err(|e| bergshamra_core::Error::XmlParse(e.to_string()))?;
            bergshamra_dsig::sign::sign_document(&rust_ctx, &mut doc)?;
            let options = uppsala::XmlWriteOptions::compact().with_doctype(true);
            Ok::<String, bergshamra_core::Error>(doc.to_xml_with_options(&options))
        })
        .map_err(to_pyerr)?;
    replace_document(&replace_xml, &signed)
}

/// Build an enveloped `<ds:Signature>` and sign ``xml`` in one step.
///
/// This is the high-level entry point for the common case (e.g. signing SAML
/// metadata): it constructs a standard enveloped-signature template
/// (``SignedInfo`` with the given canonicalization and signature methods; a
/// single ``Reference`` to ``#{reference_id}`` — or the whole document when
/// ``reference_id`` is ``None`` — carrying the enveloped-signature and
/// exclusive-c14n transforms; ``KeyInfo``/``X509Data``), inserts it as the
/// document element's first child, and signs it with the context's key (or HSM
/// signer). The signing key is the first key in the context's ``KeysManager``.
///
/// ``cert_pem`` (one or more PEM ``CERTIFICATE`` blocks) is embedded into
/// ``X509Data``; when omitted, an empty ``<ds:X509Data/>`` is emitted and the
/// signer fills it from the signing key's certificate chain if available.
///
/// ``reference_id`` must be a raw ID value **without** a leading ``#`` (the
/// ``#`` is added when building the ``Reference`` URI); an empty string or a
/// ``#``-prefixed value raises ``ValueError``. Pass ``None`` to sign the whole
/// document (an empty-URI reference).
///
/// The common ID attribute names — ``Id``, ``ID``, ``id`` and ``AssertionID``
/// — are recognized by default, so a ``reference_id`` carried by one of those
/// attributes (such as the ``ID`` on SAML metadata) resolves with no extra
/// configuration. Do **not** call :meth:`DsigContext.add_id_attr` with one of
/// these names — double-registering a default raises a duplicate-ID error. Use
/// :meth:`DsigContext.add_id_attr` only for a *non-default* ID attribute name.
#[pyfunction]
#[pyo3(signature = (ctx, xml, *, reference_id=None, signature_method=None, digest_method=None, c14n_method=None, cert_pem=None))]
#[allow(clippy::too_many_arguments)]
pub fn sign_enveloped(
    py: Python<'_>,
    ctx: &DsigContext,
    xml: &str,
    reference_id: Option<&str>,
    signature_method: Option<&str>,
    digest_method: Option<&str>,
    c14n_method: Option<&str>,
    cert_pem: Option<&str>,
) -> PyResult<String> {
    let rust_ctx = ctx.to_rust()?;
    // Validation is cheap; the parse/C14N/digest/sign work happens with the
    // GIL released (owned copies moved into the closure).
    let reference_id = reference_id.map(str::to_owned);
    let signature_method = signature_method.map(str::to_owned);
    let digest_method = digest_method.map(str::to_owned);
    let c14n_method = c14n_method.map(str::to_owned);
    let cert_pem = cert_pem.map(str::to_owned);
    py.detach(move || {
        sign_enveloped_with_context(
            &rust_ctx,
            xml,
            reference_id.as_deref(),
            signature_method.as_deref(),
            digest_method.as_deref(),
            c14n_method.as_deref(),
            cert_pem.as_deref(),
        )
    })
}

#[allow(clippy::too_many_arguments)]
fn sign_enveloped_with_context(
    ctx: &RustDsigContext,
    xml: &str,
    reference_id: Option<&str>,
    signature_method: Option<&str>,
    digest_method: Option<&str>,
    c14n_method: Option<&str>,
    cert_pem: Option<&str>,
) -> PyResult<String> {
    use bergshamra_core::algorithm;

    let sig_method = validate_signature_method(signature_method.unwrap_or(algorithm::RSA_SHA256))?;
    let dig_method = validate_digest_method(digest_method.unwrap_or(algorithm::SHA256))?;
    let c14n = validate_c14n_method(c14n_method.unwrap_or(algorithm::EXC_C14N))?;
    match reference_id {
        Some("") => {
            return Err(pyo3::exceptions::PyValueError::new_err(
                "reference_id must be a non-empty ID value; pass reference_id=None \
                 to sign the whole document",
            ));
        }
        Some(id) if id.starts_with('#') => {
            return Err(pyo3::exceptions::PyValueError::new_err(
                "reference_id must be a raw ID value without a leading '#'",
            ));
        }
        _ => {}
    }

    let key_info = build_key_info(cert_pem)?;
    let options = bergshamra_dsig::sign::EnvelopedSignatureOptions::new(
        reference_id,
        sig_method,
        dig_method,
        c14n,
        Some(&key_info),
    );
    bergshamra_dsig::sign::sign_enveloped_xml(ctx, xml, options).map_err(to_pyerr)
}

/// Build and sign an enveloped signature in a pyuppsala Document via owned XML.
///
/// pybergshamra's own operations on the same document are serialized: a
/// concurrent ``sign_document`` / ``sign_enveloped_document`` call waits
/// until this one has spliced its signature in, so each later signature
/// covers the earlier ones. The caller must not mutate the document through
/// pyuppsala while the call is in progress.
#[pyfunction]
#[pyo3(signature = (ctx, document, *, reference_id=None, signature_method=None, digest_method=None, c14n_method=None, cert_pem=None))]
#[allow(clippy::too_many_arguments)]
pub fn sign_enveloped_document(
    py: Python<'_>,
    ctx: &DsigContext,
    document: &Bound<'_, PyAny>,
    reference_id: Option<&str>,
    signature_method: Option<&str>,
    digest_method: Option<&str>,
    c14n_method: Option<&str>,
    cert_pem: Option<&str>,
) -> PyResult<()> {
    // Hold the document for the whole snapshot/sign/update sequence; see
    // `doclock` for why two concurrent signers must not interleave.
    let _busy = crate::doclock::acquire(py, document);
    // Preferred hook: splice only the computed <ds:Signature> fragment into the
    // live document (pyuppsala >= 0.13). Fallback: replace the whole document
    // through owned XML. Both are resolved before signing so a missing hook
    // is reported before any (possibly HSM-backed) signature is produced.
    let prepend_fragment = document
        .getattr("_prepend_fragment_xml")
        .ok()
        .filter(|hook| hook.is_callable());
    let replace_xml = match &prepend_fragment {
        Some(_) => None,
        None => Some(document_replace_hook(document)?),
    };
    let use_fragment = prepend_fragment.is_some();
    let mut rust_ctx = Some(ctx.to_rust()?);

    // Validate options eagerly before streaming/serializing.
    let sig_method_str = validate_signature_method(
        signature_method.unwrap_or(bergshamra_core::algorithm::RSA_SHA256),
    )?
    .to_owned();
    let dig_method_str =
        validate_digest_method(digest_method.unwrap_or(bergshamra_core::algorithm::SHA256))?
            .to_owned();
    let c14n_str =
        validate_c14n_method(c14n_method.unwrap_or(bergshamra_core::algorithm::EXC_C14N))?
            .to_owned();
    let c14n_mode = bergshamra_c14n::C14nMode::from_uri(&c14n_str).ok_or_else(|| {
        to_pyerr(bergshamra_core::Error::UnsupportedAlgorithm(format!(
            "canonicalization algorithm: {c14n_str}"
        )))
    })?;
    match reference_id {
        Some("") => {
            return Err(to_pyerr(bergshamra_core::Error::InvalidUri(
                "reference_id must be a non-empty ID value; pass None to sign the whole document"
                    .into(),
            )));
        }
        Some(id) if id.starts_with('#') => {
            return Err(to_pyerr(bergshamra_core::Error::InvalidUri(
                "reference_id must be a raw ID value without a leading '#'".into(),
            )));
        }
        _ => {}
    }

    let key_info = build_key_info(cert_pem)?;

    // Fast path: stream C14N directly from pyuppsala's live DOM arena into a
    // background SHA-NI thread, build & sign only the ~2 KiB <ds:Signature>,
    // and splice it with `_prepend_fragment_xml` (zero whole-doc serialize/parse!).
    if use_fragment
        && !document_has_doctype(document)
        && matches!(
            c14n_mode,
            bergshamra_c14n::C14nMode::Exclusive
                | bergshamra_c14n::C14nMode::ExclusiveWithComments
                | bergshamra_c14n::C14nMode::Inclusive
                | bergshamra_c14n::C14nMode::InclusiveWithComments
        )
    {
        if let Ok(stream_fn) = document.getattr("_stream_c14n") {
            if stream_fn.is_callable() {
                let mut id_attrs: Vec<String> = vec![
                    "Id".to_owned(),
                    "ID".to_owned(),
                    "id".to_owned(),
                    "AssertionID".to_owned(),
                ];
                id_attrs.extend(ctx.id_attrs.iter().cloned());

                let (sink, handle) = spawn_digest_channel(
                    py,
                    &dig_method_str,
                    id_attrs,
                    Vec::new(),
                    reference_id.map(str::to_owned),
                )?;
                let kwargs = PyDict::new(py);
                kwargs.set_item("exclusive", c14n_mode.is_exclusive())?;
                // Both URI="" and bare URI="#id" strip comments before C14N.
                kwargs.set_item("with_comments", false)?;
                kwargs.set_item("include_top_level_misc", reference_id.is_none())?;
                let stream_call = stream_fn.call((sink.clone_ref(py),), Some(&kwargs));
                let digest_res = finish_digest_channel(py, sink, handle);
                let (root_ns_decls, _stream_match, root_has_xml_attrs, _stream_dup): (
                    Vec<(String, String)>,
                    bool,
                    bool,
                    Option<String>,
                ) = stream_call
                    .map_err(|err| translate_stream_c14n_err(py, err))?
                    .extract()?;
                let scan = digest_res?;

                if let Some(dup) = scan.duplicate_id {
                    return Err(to_pyerr(bergshamra_core::Error::XmlStructure(format!(
                        "duplicate ID: {dup}"
                    ))));
                }

                let digest_bytes = scan.digest;
                let root_id_ok = reference_id.is_none() || scan.root_id_matched;
                let signed_info_safe = c14n_mode.is_exclusive() || !root_has_xml_attrs;
                if root_id_ok && signed_info_safe {
                    let ref_id_owned = reference_id.map(str::to_owned);
                    let sig_method_owned = sig_method_str.clone();
                    let dig_method_owned = dig_method_str.clone();
                    let c14n_owned = c14n_str.clone();
                    let key_info_owned = key_info.clone();
                    let rust_ctx = rust_ctx.take().expect("sign context available");
                    let sig_xml = py
                        .detach(move || {
                            let options = bergshamra_dsig::sign::EnvelopedSignatureOptions::new(
                                ref_id_owned.as_deref(),
                                &sig_method_owned,
                                &dig_method_owned,
                                &c14n_owned,
                                Some(&key_info_owned),
                            );
                            bergshamra_dsig::sign::build_enveloped_signature_from_digest(
                                &rust_ctx,
                                &digest_bytes,
                                &root_ns_decls,
                                &[],
                                options,
                            )
                        })
                        .map_err(to_pyerr)?;
                    if let Some(hook) = prepend_fragment {
                        hook.call1((sig_xml,))?;
                        return Ok(());
                    }
                }
            }
        }
    }

    // Fallback path: serialize document to owned XML and sign via DOM.
    let xml = document_xml(document)?;
    let reference_id = reference_id.map(str::to_owned);
    let rust_ctx = rust_ctx.take().expect("sign context available");
    let out = py
        .detach(move || {
            let mut doc = uppsala::parse(xml.as_str()?)
                .map_err(|e| bergshamra_core::Error::XmlParse(e.to_string()))?;
            let options = bergshamra_dsig::sign::EnvelopedSignatureOptions::new(
                reference_id.as_deref(),
                &sig_method_str,
                &dig_method_str,
                &c14n_str,
                Some(&key_info),
            );
            let signature = bergshamra_dsig::sign::sign_enveloped_document_with_node(
                &rust_ctx, &mut doc, options,
            )?;
            if use_fragment {
                let compact = uppsala::XmlWriteOptions::compact();
                Ok::<String, bergshamra_core::Error>(
                    doc.node_to_xml_with_options(signature, &compact),
                )
            } else {
                let write_options = uppsala::XmlWriteOptions::compact().with_doctype(true);
                Ok::<String, bergshamra_core::Error>(doc.to_xml_with_options(&write_options))
            }
        })
        .map_err(to_pyerr)?;
    match (prepend_fragment, replace_xml) {
        (Some(hook), _) => {
            hook.call1((out,))?;
            Ok(())
        }
        (None, Some(replace_xml)) => replace_document(&replace_xml, &out),
        (None, None) => unreachable!("one document hook is always resolved"),
    }
}

fn validate_signature_method(uri: &str) -> PyResult<&str> {
    bergshamra_crypto::sign::from_uri(uri).map_err(to_pyerr)?;
    Ok(uri)
}

fn validate_digest_method(uri: &str) -> PyResult<&str> {
    bergshamra_crypto::digest::from_uri(uri).map_err(to_pyerr)?;
    Ok(uri)
}

fn validate_c14n_method(uri: &str) -> PyResult<&str> {
    if bergshamra_c14n::C14nMode::from_uri(uri).is_some() {
        Ok(uri)
    } else {
        Err(to_pyerr(bergshamra_core::Error::UnsupportedAlgorithm(
            format!("canonicalization algorithm: {uri}"),
        )))
    }
}

/// Build the `<ds:KeyInfo>` fragment, embedding any PEM certificates found in
/// ``cert_pem`` as `<ds:X509Certificate>` elements. With no certificate an
/// empty `<ds:X509Data/>` is emitted for the signer to populate.
fn build_key_info(cert_pem: Option<&str>) -> PyResult<String> {
    let certs: Vec<String> = match cert_pem {
        Some(pem) => {
            let certs = pem_certificate_bodies(pem)?;
            if certs.is_empty() && !pem.trim().is_empty() {
                return Err(pyo3::exceptions::PyValueError::new_err(
                    "cert_pem does not contain a CERTIFICATE block",
                ));
            }
            certs
        }
        None => Vec::new(),
    };
    if certs.is_empty() {
        return Ok("<ds:KeyInfo><ds:X509Data/></ds:KeyInfo>".to_string());
    }
    let mut x509 = String::from("<ds:KeyInfo><ds:X509Data>");
    for body in certs {
        x509.push_str("<ds:X509Certificate>");
        x509.push_str(&body);
        x509.push_str("</ds:X509Certificate>");
    }
    x509.push_str("</ds:X509Data></ds:KeyInfo>");
    Ok(x509)
}

/// Extract the base64 body of each PEM ``CERTIFICATE`` block (whitespace
/// stripped), so it can be placed inside an `<ds:X509Certificate>` element.
///
/// Each body is validated by **actually base64-decoding it** with the standard
/// engine, so malformed data — stray characters, bad padding, or a non-multiple
/// of-4 length — is rejected with a clear `ValueError` rather than being
/// embedded verbatim and failing in a less obvious way downstream.
fn pem_certificate_bodies(pem: &str) -> PyResult<Vec<String>> {
    use base64::Engine;

    let mut out = Vec::new();
    let mut body = String::new();
    let mut inside = false;
    for line in pem.lines() {
        let t = line.trim();
        if t.starts_with("-----BEGIN CERTIFICATE-----") {
            if inside {
                return Err(pyo3::exceptions::PyValueError::new_err(
                    "cert_pem contains a nested BEGIN CERTIFICATE inside an \
                     unterminated CERTIFICATE block",
                ));
            }
            inside = true;
            body.clear();
        } else if t.starts_with("-----END CERTIFICATE-----") {
            if inside {
                if body.is_empty() {
                    return Err(pyo3::exceptions::PyValueError::new_err(
                        "cert_pem contains an empty CERTIFICATE block",
                    ));
                }
                base64::engine::general_purpose::STANDARD
                    .decode(&body)
                    .map_err(|e| {
                        pyo3::exceptions::PyValueError::new_err(format!(
                            "cert_pem contains invalid base64 certificate data: {e}"
                        ))
                    })?;
                out.push(std::mem::take(&mut body));
            }
            inside = false;
        } else if inside {
            for ch in t.chars() {
                if ch.is_whitespace() {
                    continue;
                }
                body.push(ch);
            }
        }
    }
    if inside {
        return Err(pyo3::exceptions::PyValueError::new_err(
            "cert_pem contains an unterminated CERTIFICATE block",
        ));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scan(
        xml: &str,
        id_attrs: &[&str],
        initial_ids: &[&str],
        expected_root_id: Option<&str>,
        chunk_size: usize,
    ) -> (bool, Option<String>) {
        let matcher = bergshamra_xml::document::IdAttrMatcher::new(id_attrs.iter().copied());
        let mut scanner = C14nIdScanner::new(
            initial_ids.iter().map(|s| (*s).to_owned()).collect(),
            expected_root_id.map(str::to_owned),
        );
        for chunk in xml.as_bytes().chunks(chunk_size) {
            scanner.feed(chunk, &matcher);
        }
        scanner.finish()
    }

    const DEFAULTS: &[&str] = &["Id", "ID", "id", "AssertionID"];

    #[test]
    fn rejects_namespaced_duplicate_id_across_elements() {
        let xml = r#"<Root ID="x"><Child xmlns:w="urn:w" w:Id="x"></Child></Root>"#;
        for chunk_size in [1, 3, 7, xml.len()] {
            let (matched, dup) = scan(xml, DEFAULTS, &[], Some("x"), chunk_size);
            assert!(matched, "chunk_size={chunk_size}");
            assert_eq!(dup.as_deref(), Some("x"), "chunk_size={chunk_size}");
        }
    }

    #[test]
    fn allows_same_element_id_aliases() {
        let xml = r#"<Root ID="x" Id="x" xmlns:w="urn:w" w:Id="x"><Child Id="y" xml:id="y"></Child></Root>"#;
        for chunk_size in [1, 2, 5, xml.len()] {
            let (matched, dup) = scan(xml, DEFAULTS, &[], Some("x"), chunk_size);
            assert!(matched, "chunk_size={chunk_size}");
            assert_eq!(dup, None, "chunk_size={chunk_size}");
        }
    }

    #[test]
    fn matches_namespaced_root_id_for_signing() {
        let xml = r#"<Root xmlns:w="urn:w" w:Id="root-1"><Child></Child></Root>"#;
        for chunk_size in [1, 4, xml.len()] {
            let (matched, dup) = scan(xml, DEFAULTS, &[], Some("root-1"), chunk_size);
            assert!(matched, "chunk_size={chunk_size}");
            assert_eq!(dup, None, "chunk_size={chunk_size}");
        }
    }

    #[test]
    fn rejects_collision_with_initial_signature_ids() {
        let xml = r#"<Root ID="r1"><Child xmlns:w="urn:w" w:Id="sig-1"></Child></Root>"#;
        for chunk_size in [1, 5, xml.len()] {
            let (_, dup) = scan(xml, DEFAULTS, &["sig-1"], None, chunk_size);
            assert_eq!(dup.as_deref(), Some("sig-1"), "chunk_size={chunk_size}");
        }
    }

    #[test]
    fn ignores_xmlns_declarations_comments_and_pis() {
        let xml = r#"<?target ID="x" ?><!-- <Fake ID="x"/> --><Root xmlns:Id="x" ID="x"><Child>text</Child></Root>"#;
        for chunk_size in [1, 3, xml.len()] {
            let (matched, dup) = scan(xml, DEFAULTS, &[], Some("x"), chunk_size);
            assert!(matched, "chunk_size={chunk_size}");
            assert_eq!(dup, None, "chunk_size={chunk_size}");
        }
    }

    #[test]
    fn unescapes_c14n_attribute_entities() {
        let xml = r#"<Root ID="a&amp;b"><Child xmlns:w="urn:w" w:Id="a&amp;b"></Child></Root>"#;
        for chunk_size in [1, 4, xml.len()] {
            let (matched, dup) = scan(xml, DEFAULTS, &[], Some("a&b"), chunk_size);
            assert!(matched, "chunk_size={chunk_size}");
            assert_eq!(dup.as_deref(), Some("a&b"), "chunk_size={chunk_size}");
        }
    }
}
