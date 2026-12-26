//! The NVIDIA OpenShell driver: each admitted call as the
//! gateway calls the plan's table names, between a claim on the desk at the
//! Enclave and its release.
//!
//! A change runs in one order, and every step that refuses says so by the
//! contract's code:
//!
//! 1. its gateway token, from the call's own credential (`signin`) or, under
//!    `ekka_desk_pass.v1`, a pass Govern issues for the call's own Gate Token
//!    (`desk_pass`); nothing else happens without one;
//! 2. its claim on the desk at the Enclave (`claims`); a busy desk is
//!    `DESK_BUSY`, and the claim names the desk's required providers;
//! 3. what must hold before the call (the creation policy a policy change is
//!    held to; a required provider is never detached);
//! 4. the gateway call, with the operation's request id as OpenShell's
//!    `request_id`;
//! 5. a read-back of the desk; its answer written to the operation's record;
//!    and only then the release with its outcome ([`Backend::conclude`]).
//!
//! A refusal before the call releases the claim `refused`: nothing changed.
//! Every release follows the record's settle (the plan's order): a record
//! that cannot be written keeps the desk held.
//! A call whose answer is lost, or that the gateway holds as UNCERTAIN, may
//! still finish: it answers `running` (202, the request id) and its claim is
//! NOT released, so the desk stays held and no person can release it by
//! hand; only recovery (`recover.rs`) frees it. A
//! change that completed but whose desk does not match answers `unknown`.
//! Reads (`status`, `policy_get`, `discovery_evidence`) take no claim.

pub(crate) mod provider_connect;

use openshell_proto::openshell::sandbox::v1::SandboxPolicy;
use openshell_proto::openshell::v1::{
    CreateSandboxRequest, ProviderProfile, Sandbox, SandboxPhase, SandboxRestartPolicy,
    SandboxSpec, SandboxTemplate,
};
use serde_json::Value;

use crate::answer::{Answer, Code, DeskFacts};
use crate::claims::{ClaimError, Claims, Outcome, ReadBack};
use crate::desk_pass::PassError;
use crate::enforce;
use crate::gateway::{Gateway, GatewayError};
use crate::normalize::{message, message_digest, message_json, POLICY};
use crate::protected;
use crate::providers;
use crate::signin::{Bearer, SignIn, SignInError};
use crate::store::PendingRelease;
use crate::token::Admitted;

/// The label that marks a sandbox as an EKKA desk, and the one naming the
/// operation that made it. The Enclave reads both.
pub const DESK_LABEL: &str = "ekka.ai/desk";
pub const OPERATION_LABEL: &str = "ekka.ai/operation";
/// The desk's EKKA ID, as the Enclave minted it at create.
pub const DESK_ID_LABEL: &str = crate::enforce::DESK_ID_LABEL;
/// The annotation the Enclave's auto-registration reads as the desk's
/// REQUIRED providers.
pub const PROVIDERS_ANNOTATION: &str = "ekka.ai/desk-providers";
/// The wait between two reads of a change the gateway is still carrying out
/// (a create before its policy is loaded, a delete before the sandbox is
/// gone, a stop before it stops).
const SETTLE_WAIT: std::time::Duration = std::time::Duration::from_millis(250);
/// What the settle window leaves of the call's deadline, at most: room to
/// write the record, release the claim and answer before the server's own
/// deadline answers `running` for it.
const SETTLE_MARGIN: std::time::Duration = std::time::Duration::from_secs(10);

/// Every change is read back for at least this long after its send, even
/// when the send itself outlasted the call: the server has answered
/// `running` by then, and these reads are how the change concludes on its own
/// rather than waiting for recovery.
const SETTLE_AFTER_SEND: std::time::Duration = std::time::Duration::from_secs(5);

/// HOW LONG A CHANGE IS READ BACK: the call's deadline less a margin, from the
/// moment it was admitted (and never less than [`SETTLE_AFTER_SEND`] after the
/// send). A fixed window was shorter than the gateway is
/// (a delete takes longer than 5 s), so a finished change answered `running`.
/// The margin is at most half the deadline, so a short deadline still reads.
#[must_use]
pub fn settle_window(deadline: std::time::Duration) -> std::time::Duration {
    deadline.saturating_sub(SETTLE_MARGIN.min(deadline / 2))
}

/// The backend the driver reaches.
pub struct Backend {
    pub gateway: Gateway,
    /// The one sign-in mode the config names.
    pub signin: SignIn,
    pub claims: Claims,
    /// The operation records: a change's answer is written here BEFORE its
    /// claim is released ([`Backend::conclude`]).
    pub records: Records,
    /// How long after its admission a change is read back:
    /// [`settle_window`] of the configured deadline.
    pub settle_for: std::time::Duration,
    /// The discovery permits (`permits.rs`): written only by `approval_mode`
    /// after the backend reads `auto` back, removed before `manual` and
    /// before a delete.
    pub permits: std::sync::Arc<crate::permits::Permits>,
    /// How `discovery_evidence` waits for a desk to settle.
    pub evidence: discovery::EvidenceTimings,
    /// The baseline policy `grant_facts` digests: [`BASELINE_POLICY`] in the
    /// adapter that serves calls; a test points it at its own file.
    pub baseline_policy: std::path::PathBuf,
}

/// Where the installer mounts the installation's baseline policy, read-only
/// (contracts 0.83.0). No request and no configuration names another path.
pub const BASELINE_POLICY: &str = "/etc/ekka-backend/baseline-policy.json";

/// Where the driver writes a change's answer before it releases the claim.
/// A production build has only a store: "no records" cannot be built
/// outside a test, so a release can never skip the write (an optional
/// store would fail open).
pub enum Records {
    Store(std::sync::Arc<crate::store::Store>),
    /// A driver unit test: no record exists, nothing is written first.
    #[cfg(test)]
    Unrecorded,
}

/// What became of a release.
enum Release {
    Done,
    /// Still owed, as it was.
    Owed,
    /// Still owed, now as this outcome.
    OwedAs(Outcome),
}

/// A refusal before any change, by its code.
fn refused(code: Code) -> Answer {
    Answer::refused(code)
}

/// What the driver writes to the operation's record, durably, before it
/// acts. Each says whether it was written: an unwritten note sends
/// nothing.
pub trait Notes: Send + Sync {
    /// The one backend id this change may act on: before a delete is sent
    /// (once the desk is gone it cannot be read), and before the stop of a
    /// held desk.
    fn backend_id(&self, id: &str) -> bool;
    /// That this change is about to be sent: only after its claim and every
    /// check passed, right before the gateway call. A record with no send
    /// noted was never sent, so recovery never re-issues it.
    fn sending(&self) -> bool;
    /// That the gateway call `sending` preceded has RETURNED, whatever it
    /// answered: the send's end, noted right after it. A start with no end
    /// is in flight, and no settle marker counts for it.
    fn sent(&self) {}
    /// Whether this send RE-ISSUES a change sent before. OpenShell checks who
    /// asks and finds the target BEFORE it looks up the original
    /// (`mutation_replay.rs` at e1f3c82, lines 150-170), so a refusal of a
    /// re-issue says nothing about the original.
    fn reissue(&self) -> bool {
        false
    }
}

/// In tests: a FIRST send whose every note succeeds.
#[cfg(test)]
pub struct Noted;

#[cfg(test)]
impl Notes for Noted {
    fn backend_id(&self, _: &str) -> bool {
        true
    }
    fn sending(&self) -> bool {
        true
    }
}

/// What a start holds its desk to.
enum StartRule {
    /// A grant with no CPU and memory limit: a desk made before limits starts as it always did.
    NoLimit,
    /// Its grant's limit: the desk must hold a limit inside it.
    Within(crate::resources::Ceiling),
    /// A start recorded before records kept its limit: what it was held to cannot be told, so never `ready`.
    Unknown,
}

impl Backend {
    /// The gateway token for this call, by the configured mode only: from the
    /// call's credential, or a pass for the call's own Gate Token. `a` is
    /// admitted, so no pass is ever asked for a call that was not. A read-back
    /// or a recovery runs inside the CURRENT call and carries its credential
    /// and Gate Token (`recover.rs`).
    pub(crate) async fn bearer(&self, a: &Admitted) -> Result<Bearer, Answer> {
        let credential = &a.verified().credential;
        match &self.signin {
            SignIn::ClientCredentials(tokens) => {
                // Verification required it in this mode; refused if absent.
                let Some(secret) = credential.bearer() else {
                    return Err(refused(Code::CredentialMissing));
                };
                tokens
                    .bearer(secret)
                    .await
                    .map(Bearer::fixed)
                    .map_err(|e| match e {
                        SignInError::Rejected => refused(Code::BackendRefused),
                        SignInError::Unreachable(_) | SignInError::Mismatch(_) => {
                            refused(Code::BackendUnavailable)
                        }
                    })
            }
            // The pass carries its deadline, and the Bearer renews it for this
            // same Gate Token before any gateway call past it.
            SignIn::DeskPass(passes) => {
                let gate = credential.gate_token_shared();
                match passes.issue(&gate).await {
                    Ok(p) => Ok(Bearer::pass(p, passes.clone(), gate)),
                    Err(PassError::Refused { .. }) => Err(refused(Code::BackendRefused)),
                    Err(PassError::Unavailable(_)) => Err(refused(Code::BackendUnavailable)),
                }
            }
        }
    }

    /// What a gateway refusal of a READ answers.
    fn read_failed(&self, e: &GatewayError) -> Answer {
        refused(self.read_refusal(e))
    }

    /// What a failed read answers; a sign-in the desk backend rejected is dropped, never used again.
    fn read_refusal(&self, e: &GatewayError) -> Code {
        if *e == GatewayError::Unauthenticated {
            self.signin.rejected();
        }
        match e {
            GatewayError::NotFound => Code::DeskNotFound,
            GatewayError::Unauthenticated | GatewayError::PermissionDenied => Code::BackendRefused,
            _ => Code::BackendUnavailable,
        }
    }

    /// What the desk is now: GetSandbox and its loaded policy revision.
    async fn facts(
        &self,
        bearer: &Bearer,
        name: &str,
    ) -> Result<Option<(Sandbox, DeskFacts)>, GatewayError> {
        self.facts_with(bearer, name, false).await
    }

    /// [`Self::facts`], and with `with_policy` the loaded policy itself beside its digest: only the policy read asks,
    /// so no other answer carries it.
    async fn facts_with(
        &self,
        bearer: &Bearer,
        name: &str,
        with_policy: bool,
    ) -> Result<Option<(Sandbox, DeskFacts)>, GatewayError> {
        let Some(sb) = self.gateway.sandbox(bearer, name).await? else {
            return Ok(None);
        };
        let (sb, policy_digest, policy) = match self.gateway.policy_status(bearer, name).await {
            Ok(status) => {
                let rev = status.revision.unwrap_or_default();
                // The wall the desk enforces is the LOADED revision; while a
                // newer one is not loaded, its digest is not reported, as the
                // Enclave reports it.
                let loaded = (rev.version == status.active_version)
                    .then_some(rev.policy.as_ref())
                    .flatten();
                let digest = loaded.and_then(|p| message_digest(POLICY, p));
                // The document beside its digest, in the same canonical form, and only when it fits the bound.
                let policy = (with_policy && digest.is_some())
                    .then(|| loaded.and_then(|p| message_json(POLICY, p)))
                    .flatten()
                    .filter(within_policy_bound);
                (sb, digest, policy)
            }
            // Found a moment ago, its policy now NOT_FOUND. GetSandbox is
            // asked again, and only its NOT_FOUND makes the desk gone (a
            // delete landing between the two reads); never assumed, or a
            // delete would be released as done while the desk is there.
            // Still there: the desk has NO POLICY REPORTED YET, measured on
            // NVIDIA OpenShell right after a create (its supervisor reports
            // the policy a moment later). No digest, so nothing that needs
            // one is done yet.
            Err(GatewayError::NotFound) => match self.gateway.sandbox(bearer, name).await? {
                None => return Ok(None),
                Some(now) => (now, None, None),
            },
            Err(e) => return Err(e),
        };
        let meta = sb.metadata.clone().unwrap_or_default();
        let facts = DeskFacts {
            backend_id: is_uuid(&meta.id).then(|| meta.id.clone()),
            resource_version: Some(meta.resource_version.to_string()),
            policy_digest,
            policy,
            providers_digest: None,
            providers: Some(
                sb.spec
                    .as_ref()
                    .map(|s| s.providers.clone())
                    .unwrap_or_default(),
            ),
            // The backend's record of the limit, when it holds one this
            // contract states; the kernel's values are the Enclave's to read.
            resources: crate::resources::Held::of(&sb).limit(),
            ..DeskFacts::default()
        };
        Ok(Some((sb, facts)))
    }

    /// The digest of the desk's providers, as the Enclave pins it.
    async fn providers_digest(&self, bearer: &Bearer, names: &[String]) -> Option<String> {
        let mut found = Vec::with_capacity(names.len());
        for n in names {
            let (p, f) = providers::read(&self.gateway, bearer, n).await.ok()?;
            found.push((n.clone(), p, f));
        }
        let items: Vec<_> = found.iter().map(|(n, p, f)| (n.as_str(), p, f)).collect();
        providers::desk_digest(&items).ok()
    }

    /// `status`: the desk now, with its providers' digest.
    pub async fn status(&self, a: &Admitted, name: &str) -> Answer {
        let bearer = match self.bearer(a).await {
            Ok(b) => b,
            Err(answer) => return answer,
        };
        match self.facts(&bearer, name).await {
            Ok(Some((sb, mut facts))) => {
                let names = facts.providers.clone().unwrap_or_default();
                facts.providers_digest = self.providers_digest(&bearer, &names).await;
                if facts.policy_digest.is_none() || facts.providers_digest.is_none() {
                    // The desk exists, but what it enforces cannot be told now.
                    return Answer::unknown();
                }
                if crate::resources::Held::of(&sb) == crate::resources::Held::Other {
                    // A limit this contract cannot state: what the desk is
                    // held to cannot be told. A desk made before limits were
                    // required holds none and reads as it always did, with no
                    // `resources`.
                    return Answer::unknown();
                }
                Answer::ready(facts)
            }
            Ok(None) => refused(Code::DeskNotFound),
            Err(e) => self.read_failed(&e),
        }
    }

    /// `policy_get`: the desk's policy digest and version, and the live policy itself (contracts 0.75.0).
    pub async fn policy_get(&self, a: &Admitted, name: &str) -> Answer {
        let bearer = match self.bearer(a).await {
            Ok(b) => b,
            Err(answer) => return answer,
        };
        match self.facts_with(&bearer, name, true).await {
            Ok(Some((_, facts))) if facts.policy_digest.is_some() => Answer::ready(DeskFacts {
                providers: None,
                ..facts
            }),
            Ok(Some(_)) => Answer::unknown(),
            Ok(None) => refused(Code::DeskNotFound),
            Err(e) => self.read_failed(&e),
        }
    }

    /// Claim the desk. `Ok` carries its required providers, `None` when the
    /// Enclave did not name them (one older than contracts 0.64.0).
    async fn claim(&self, a: &Admitted, desk: &str) -> Result<Option<Vec<String>>, Answer> {
        match self.claims.claim(desk, &a.verified().request_id).await {
            Ok(required) => Ok(required),
            Err(ClaimError::Refused(code)) if code == "DESK_BUSY" => Err(refused(Code::DeskBusy)),
            Err(ClaimError::Refused(_)) => Err(refused(Code::BackendRefused)),
            Err(ClaimError::Unavailable(_)) => Err(refused(Code::BackendUnavailable)),
        }
    }

    /// CONCLUDE a change: its answer is written to its record FIRST (tried
    /// twice), and only then is its claim released (the plan's order: the
    /// claim is released only after the record is settled). Unwritten, the
    /// desk stays held and the change answers `running`, as its record still
    /// says: recovery settles it later. With no record store (a driver test)
    /// there is nothing to write first.
    async fn conclude(
        &self,
        a: &Admitted,
        desk: &str,
        outcome: Outcome,
        rb: Option<&ReadBack>,
        answer: Answer,
    ) -> Answer {
        let rid = &a.verified().request_id;
        // In a production build this match has ONE arm: there is no
        // "no records" to take (clippy calls an `if let` on it irrefutable).
        let records = match &self.records {
            Records::Store(store) => Some(store),
            #[cfg(test)]
            Records::Unrecorded => None,
        };
        let Some(records) = records else {
            self.try_release(desk, rid, outcome, rb).await;
            return answer;
        };
        // The release is OWED from the moment the answer is written, in the
        // same write: a failed release, or a crash before it, is retried at
        // the next call and at startup (`release_pending`), never by sending
        // the change again.
        let owed = PendingRelease {
            outcome: outcome.name().to_string(),
            read_back: rb.map(ReadBack::wire),
        };
        let written = records.settle_releasing(rid, &answer, &owed).or_else(|e| {
            tracing::warn!(request_id = %rid, error = ?e, "operationSettleRetried");
            records.settle_releasing(rid, &answer, &owed)
        });
        if let Err(e) = written {
            tracing::error!(request_id = %rid, desk, error = ?e, "operationNotSettledDeskKept");
            return Answer::running(rid);
        }
        self.release_owed(records, desk, rid, outcome, rb).await;
        answer
    }

    /// Send the release `request_id` owes and record what became of it.
    async fn release_owed(
        &self,
        records: &crate::store::Store,
        desk: &str,
        request_id: &str,
        outcome: Outcome,
        rb: Option<&ReadBack>,
    ) {
        let noted = match self.try_release(desk, request_id, outcome, rb).await {
            Release::Done => records.released(request_id),
            Release::Owed => return,
            Release::OwedAs(o) => records.note_release(
                request_id,
                &PendingRelease {
                    outcome: o.name().to_string(),
                    read_back: None,
                },
            ),
        };
        if let Err(e) = noted {
            tracing::warn!(request_id, desk, error = ?e, "releaseNotNoted");
        }
    }

    /// One release, read the way a retry must read it.
    ///
    /// - Done: the Enclave released it, or answers that this change no longer
    ///   holds the desk (`DESK_NOT_HELD`, `DESK_HELD_BY_ANOTHER`, or
    ///   `DESK_BUSY` when a job does: an earlier release went through and its
    ///   answer was lost, or a stop of a held desk was never claimed).
    /// - A refusal that a retry would only repeat (`READ_BACK_MISMATCH`,
    ///   `READ_BACK_REQUIRED`) is released `unknown` instead: the desk stays
    ///   held, marked for a person, and is never retried forever.
    /// - Anything else stays owed: the desk stays held, the safe side.
    async fn try_release(
        &self,
        desk: &str,
        request_id: &str,
        outcome: Outcome,
        rb: Option<&ReadBack>,
    ) -> Release {
        match self.claims.release(desk, request_id, outcome, rb).await {
            Ok(_) => Release::Done,
            Err(ClaimError::Refused(code))
                if code == "DESK_NOT_HELD"
                    || code == "DESK_HELD_BY_ANOTHER"
                    || code == "DESK_BUSY" =>
            {
                tracing::info!(desk, request_id, code, "deskAlreadyReleased");
                Release::Done
            }
            Err(ClaimError::Refused(code))
                if (code == "READ_BACK_MISMATCH" || code == "READ_BACK_REQUIRED")
                    && outcome != Outcome::Unknown =>
            {
                tracing::warn!(desk, request_id, code, "deskReleasedUnknownForAPerson");
                match self
                    .claims
                    .release(desk, request_id, Outcome::Unknown, None)
                    .await
                {
                    Ok(_) => Release::Done,
                    Err(e) => {
                        tracing::warn!(desk, request_id, error = ?e, "deskReleaseFailed");
                        Release::OwedAs(Outcome::Unknown)
                    }
                }
            }
            Err(e) => {
                tracing::warn!(desk, request_id, error = ?e, "deskReleaseFailed");
                Release::Owed
            }
        }
    }

    /// Retry every release a settled change still owes: before every call,
    /// and at startup. Idempotent: a release that went through answers that
    /// the change no longer holds the desk.
    pub async fn release_pending(&self) {
        let records = match &self.records {
            Records::Store(store) => Some(store),
            #[cfg(test)]
            Records::Unrecorded => None,
        };
        let Some(records) = records else {
            return;
        };
        let owed = match records.releasing() {
            Ok(o) => o,
            Err(e) => {
                tracing::warn!(error = ?e, "releasingUnreadable");
                return;
            }
        };
        for rec in owed {
            let Some(p) = rec.release_pending.as_ref() else {
                continue;
            };
            let Some(outcome) = Outcome::from_name(&p.outcome) else {
                tracing::error!(request_id = %rec.request_id, "releaseOutcomeUnreadable");
                continue;
            };
            let rb = p.read_back.as_ref().and_then(ReadBack::from_wire);
            if p.read_back.is_some() && rb.is_none() {
                tracing::error!(request_id = %rec.request_id, "releaseReadBackUnreadable");
                continue;
            }
            self.release_owed(records, &rec.desk, &rec.request_id, outcome, rb.as_ref())
                .await;
        }
    }

    /// Refuse before any change, freeing the claim.
    async fn refuse_claimed(&self, a: &Admitted, desk: &str, code: Code) -> Answer {
        self.conclude(a, desk, Outcome::Refused, None, refused(code))
            .await
    }

    /// A send that could not be noted is not sent. A first send is refused,
    /// its claim freed; a RE-ISSUE stays running, its desk held (the
    /// original may have run).
    async fn not_noted(&self, a: &Admitted, desk: &str, notes: &dyn Notes) -> Answer {
        if notes.reissue() {
            return Answer::running(&a.verified().request_id);
        }
        self.refuse_claimed(a, desk, Code::BackendUnavailable).await
    }

    /// What a gateway refusal of a CHANGE answers. A change that may still
    /// finish answers `running` and keeps its claim; one the gateway decided
    /// against releases it `refused`.
    ///
    /// A RE-ISSUE is never refused: whatever the gateway answers, NotFound
    /// included (the original delete may have succeeded), it was decided
    /// before the original was looked up. Only a success the read-back
    /// confirms settles a re-issue; until then the change stays running and
    /// its desk held.
    async fn change_failed(
        &self,
        a: &Admitted,
        desk: &str,
        e: GatewayError,
        reissue: bool,
    ) -> Answer {
        if reissue {
            if matches!(e, GatewayError::Unauthenticated) {
                self.signin.rejected();
            }
            tracing::warn!(request_id = %a.verified().request_id, desk, error = ?e, "reissueRefusedDeskKept");
            return Answer::running(&a.verified().request_id);
        }
        let code = match e {
            GatewayError::Unavailable
            | GatewayError::Uncertain
            | GatewayError::ReplayUnavailable => {
                return Answer::running(&a.verified().request_id);
            }
            // Another payload under this id: whatever ran under it may have
            // changed the desk, so the desk stays held for a person.
            GatewayError::PayloadMismatch => {
                tracing::error!(request_id = %a.verified().request_id, "requestIdPayloadMismatch");
                return Answer::running(&a.verified().request_id);
            }
            GatewayError::NotFound => Code::DeskNotFound,
            GatewayError::Refused {
                code: tonic::Code::AlreadyExists,
                ..
            } => Code::DeskExists,
            GatewayError::Refused {
                code: tonic::Code::Aborted,
                ..
            } => Code::VersionConflict,
            GatewayError::Unauthenticated => {
                self.signin.rejected();
                Code::BackendRefused
            }
            // Not sent: the pass ran out and none could be had. Nothing changed.
            GatewayError::NoPass => Code::BackendUnavailable,
            _ => Code::BackendRefused,
        };
        self.refuse_claimed(a, desk, code).await
    }

    /// Read the desk back until `done` says the change shows, until the
    /// settle window ends: [`settle_window`] from this call's admission, and
    /// at least [`SETTLE_AFTER_SEND`] from now. A read-back or a recovery
    /// runs inside another call (often a read): [`SETTLE_AFTER_SEND`] only.
    /// A READ ERROR IS "NOT SHOWN YET": read again until the window ends.
    /// Measured on NVIDIA OpenShell: right after a create, and while a desk is
    /// being removed, a read answers an error, not the change. Only a read
    /// that shows the change (`done`) is ever `ready`. A refused token or
    /// client (UNAUTHENTICATED, PERMISSION_DENIED) will not pass by waiting:
    /// it ends the settle at once. A window that ends on an error returns it,
    /// so the change stays `running` with its desk held (never released as
    /// `unknown` on a read that failed). The first error's code is logged,
    /// once per change.
    /// `None` when it never showed: the change is still being carried out.
    /// EVERY READ ENDS WITH THE WINDOW: a read still waiting on the gateway
    /// then (a call may wait 30 s) has shown nothing, so it is never `ready`.
    async fn settle<F>(
        &self,
        a: &Admitted,
        bearer: &Bearer,
        name: &str,
        done: F,
    ) -> Result<Option<Option<(Sandbox, DeskFacts)>>, GatewayError>
    where
        F: Fn(Option<&(Sandbox, DeskFacts)>) -> bool,
    {
        let now = tokio::time::Instant::now();
        let until = a
            .admitted_at()
            .map_or(now, |at| at + self.settle_for)
            .max(now + SETTLE_AFTER_SEND);
        let mut failed: Option<GatewayError> = None;
        loop {
            let Ok(read) = tokio::time::timeout_at(until, self.facts(bearer, name)).await else {
                return failed.map_or(Ok(None), Err);
            };
            match read {
                Ok(now) if done(now.as_ref()) => return Ok(Some(now)),
                Ok(_) => failed = None,
                // A refused token, or no pass to send, will not pass by
                // waiting: the change stays running, left to recovery.
                Err(
                    e @ (GatewayError::Unauthenticated
                    | GatewayError::PermissionDenied
                    | GatewayError::NoPass),
                ) => return Err(e),
                Err(e) => {
                    if failed.is_none() {
                        tracing::info!(desk = %name, error = %e, "settleReadNotYet");
                    }
                    failed = Some(e);
                }
            }
            if tokio::time::Instant::now() + SETTLE_WAIT >= until {
                return failed.map_or(Ok(None), Err);
            }
            tokio::time::sleep(SETTLE_WAIT).await;
        }
    }

    /// Answer a change the gateway accepted, from its read-back: `ready` and
    /// released with the read-back, `unknown` (released so) when it does not
    /// match, `running` (claim kept) when it has not shown yet. When the
    /// change is known to have `stopped` (a settle marker), not shown is
    /// final: `unknown`.
    #[allow(clippy::too_many_arguments)]
    async fn finish(
        &self,
        a: &Admitted,
        desk: &str,
        read: Result<Option<Option<(Sandbox, DeskFacts)>>, GatewayError>,
        matches: impl Fn(&Sandbox, &DeskFacts) -> bool,
        providers_moved: bool,
        bearer: &Bearer,
        stopped: bool,
    ) -> Answer {
        match read {
            Ok(Some(Some((sb, mut facts)))) if matches(&sb, &facts) => {
                let Some(backend_id) = facts.backend_id.clone() else {
                    return self
                        .conclude(a, desk, Outcome::Unknown, None, Answer::unknown())
                        .await;
                };
                let Some(policy_digest) = facts.policy_digest.clone() else {
                    return Answer::running(&a.verified().request_id);
                };
                let providers_digest = if providers_moved {
                    let names = facts.providers.clone().unwrap_or_default();
                    let d = self.providers_digest(bearer, &names).await;
                    facts.providers_digest.clone_from(&d);
                    d
                } else {
                    None
                };
                let rb = ReadBack::Live {
                    sandbox_id: backend_id,
                    policy_digest,
                    providers_digest,
                };
                self.conclude(a, desk, Outcome::Ready, Some(&rb), Answer::ready(facts))
                    .await
            }
            Ok(Some(_)) => {
                self.conclude(a, desk, Outcome::Unknown, None, Answer::unknown())
                    .await
            }
            Ok(None) if stopped => {
                self.conclude(a, desk, Outcome::Unknown, None, Answer::unknown())
                    .await
            }
            // Not shown yet, or the read-back was lost: the change may still
            // finish, so the claim stays held.
            Ok(None) | Err(_) => Answer::running(&a.verified().request_id),
        }
    }

    /// `create`, held to its grant before anything.
    pub async fn create(
        &self,
        a: &Admitted,
        body: &enforce::CreateBody,
        notes: &dyn Notes,
    ) -> Answer {
        let grant = match enforce::grant(a.verified().grant.as_ref()) {
            Ok(g) => g,
            Err(code) => return refused(code),
        };
        let asked = match enforce::create(&grant, body) {
            Ok(p) => p,
            Err(code) => return refused(code),
        };
        let Some(policy) = message::<SandboxPolicy>(POLICY, &asked) else {
            return refused(Code::RequestInvalid);
        };
        let bearer = match self.bearer(a).await {
            Ok(b) => b,
            Err(answer) => return answer,
        };
        // Each provider's configuration, as the gateway holds it now, must
        // be the one the grant pins, by the function `ekka-backend digest
        // provider` prints for the kit, so the two never disagree.
        let pins = Some(&grant.provider_config_digests);
        match self.profiles(&bearer, &body.providers, pins).await {
            Err(e) => return self.read_failed(&e),
            Ok(None) => return refused(Code::ConstraintProviderConfigDigests),
            Ok(Some(profiles)) => {
                if protected::hooked(&asked) {
                    if let Err(code) = protected::covers(&asked, &profiles) {
                        return refused(code);
                    }
                }
            }
        }
        if let Err(answer) = self.claim(a, &body.name).await {
            return answer;
        }
        self.create_send(a, &bearer, body, Some(policy), Some(notes))
            .await
    }

    /// The one CreateSandboxRequest a create sends, built only from the body
    /// and the request id, so a re-issue sends the same bytes (the gateway
    /// refuses another payload under a request id it has seen).
    fn create_request(
        body: &enforce::CreateBody,
        policy: SandboxPolicy,
        request_id: &str,
    ) -> CreateSandboxRequest {
        let mut environment: std::collections::HashMap<String, String> = body
            .environment
            .iter()
            .filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_string())))
            .collect();
        // The desk's EKKA ID, the one thing a desk is told about itself: its programs (a status reporter, for
        // example) join their records to EKKA's by it.
        if let Some(id) = &body.desk_id {
            environment.insert(enforce::DESK_ID_ENV.to_string(), id.clone());
        }
        CreateSandboxRequest {
            name: body.name.clone(),
            spec: Some(SandboxSpec {
                template: Some(SandboxTemplate {
                    image: body.image.clone(),
                    // Limits only: NVIDIA OpenShell's Docker driver refuses a request.
                    resources: body.resources.map(|r| r.template()),
                    ..Default::default()
                }),
                policy: Some(policy),
                providers: body.providers.clone(),
                environment,
                // Declared services: ekka-desk-init is the main program, OpenShell never replaces the desk
                // No services: exactly as before.
                command: body
                    .services
                    .as_ref()
                    .map(|s| s.main_command())
                    .unwrap_or_default(),
                restart_policy: if body.services.is_some() {
                    SandboxRestartPolicy::Never as i32
                } else {
                    0
                },
                ..Default::default()
            }),
            labels: [
                (DESK_LABEL.to_string(), "true".to_string()),
                (OPERATION_LABEL.to_string(), request_id.to_string()),
            ]
            .into_iter()
            .chain(
                body.desk_id
                    .iter()
                    .map(|id| (DESK_ID_LABEL.to_string(), id.clone())),
            )
            .collect(),
            // The agent's required providers are the ones the desk is made
            // with: auto-registration reads this.
            annotations: [(PROVIDERS_ANNOTATION.to_string(), body.providers.join(","))]
                .into_iter()
                .collect(),
            request_id: request_id.to_string(),
            ..Default::default()
        }
    }

    async fn create_send(
        &self,
        a: &Admitted,
        bearer: &Bearer,
        body: &enforce::CreateBody,
        policy: Option<SandboxPolicy>,
        send: Option<&dyn Notes>,
    ) -> Answer {
        let name = body.name.as_str();
        // `None`: a read-back only (a settle marker said the change stopped),
        // nothing is sent. Otherwise noted durably first: not noted, not sent.
        if let Some(notes) = send {
            // A re-issue whose policy cannot be rebuilt is not sent.
            let Some(policy) = policy else {
                return Answer::running(&a.verified().request_id);
            };
            let msg = Self::create_request(body, policy, &a.verified().request_id);
            if !notes.sending() {
                return self.not_noted(a, name, notes).await;
            }
            let sent = self.gateway.create(bearer, msg).await;
            notes.sent();
            if let Err(e) = sent {
                return self.change_failed(a, name, e, notes.reissue()).await;
            }
        }
        // DONE IS LOADED: the sandbox exists AND its policy is loaded. It
        // exists before its policy loads, and a read-back then has no policy
        // digest to report, so stopping at "exists" answered `running` for
        // every create, though the desk was ready a second later.
        let read = self
            .settle(a, bearer, name, |d| {
                d.is_some_and(|(_, f)| f.policy_digest.is_some())
            })
            .await;
        // WHAT WAS APPROVED, not only what was asked for. The policy the
        // desk LOADED must be the approved one (the grant pinned this digest
        // at admission); not loaded yet is still running. And each
        // provider's configuration, read again now the desk exists, must be
        // the one the grant pins: one changed while the desk was made never
        // finishes as approved. A read-back with no grant (a settle marker)
        // cannot confirm the providers: `unknown`, the desk held.
        let approved = self.approved(a, body);
        let approved_policy = approved.as_ref().map(|p| p.policy_digest.clone());
        let providers_ok = match &read {
            Ok(Some(Some(_))) => {
                let pins = approved.as_ref().map(|p| &p.provider_config_digests);
                self.providers_still_approved(bearer, &body.providers, pins)
                    .await
            }
            _ => Ok(false),
        };
        let (read, providers_ok) = match providers_ok {
            Ok(ok) => (read, ok),
            // The providers could not be read: still running, claim kept.
            Err(e) => (Err(e), false),
        };
        let expected = Self::expected(body);
        self.finish(
            a,
            name,
            read,
            |sb, facts| {
                let json = message_json(crate::normalize::SANDBOX, sb).unwrap_or(Value::Null);
                enforce::result_matches(&expected, &json)
                    && sb.metadata.as_ref().is_some_and(|m| {
                        m.labels.get(OPERATION_LABEL) == Some(&a.verified().request_id)
                    })
                    && providers_ok
                    && (facts.policy_digest.is_none() || facts.policy_digest == approved_policy)
            },
            false,
            bearer,
            send.is_none(),
        )
        .await
    }

    /// What the desk a create made must hold, from the create as it was sent.
    /// `EKKA_DESK_ID` comes from `desk_id`, or, for a create an older adapter
    /// admitted, from the caller's environment; the label only from `desk_id`.
    pub(crate) fn expected(body: &enforce::CreateBody) -> enforce::Expected<'_> {
        enforce::Expected {
            image: &body.image,
            policy: &body.policy,
            providers: &body.providers,
            resources: body.resources,
            command: body.services.as_ref().map(|s| s.main_command()),
            env_id: body.desk_id.as_deref().or_else(|| {
                body.environment
                    .get(enforce::DESK_ID_ENV)
                    .and_then(Value::as_str)
            }),
            label_id: body.desk_id.as_deref(),
        }
    }

    /// What the grant approved for this create: from the grant when this
    /// call holds one, else from the operation's record, where admission
    /// wrote it while the token was verified (a settle marker's read-back
    /// carries no grant, and a Govern key rotated since must not strand the
    /// desk). Neither: `None`, and the create cannot finish as approved.
    fn approved(&self, a: &Admitted, body: &enforce::CreateBody) -> Option<crate::store::Approved> {
        if let Ok(g) = enforce::grant(a.verified().grant.as_ref()) {
            return Some(crate::store::Approved {
                policy_digest: crate::digest_cmd::policy_digest(&body.policy)?,
                provider_config_digests: g.provider_config_digests,
            });
        }
        let records = match &self.records {
            Records::Store(store) => Some(store),
            #[cfg(test)]
            Records::Unrecorded => None,
        }?;
        records
            .get(&a.verified().request_id)
            .ok()
            .flatten()
            .and_then(|r| r.approved)
    }

    /// Whether each of `names` holds, at the gateway now, the configuration
    /// `pins` approves. No pins (a read-back with no grant), a provider
    /// gone, or one changed: `false`. A read that fails: the error, so the
    /// change stays running.
    async fn providers_still_approved(
        &self,
        bearer: &Bearer,
        names: &[String],
        pins: Option<&std::collections::BTreeMap<String, String>>,
    ) -> Result<bool, GatewayError> {
        if pins.is_none() {
            return Ok(false);
        }
        Ok(self.profiles(bearer, names, pins).await?.is_some())
    }

    /// The profile the gateway applies for each of `names` now; `None` when
    /// one is not there, or its configuration is not the one `pins` approves.
    /// No pins: whatever the gateway holds.
    async fn profiles(
        &self,
        bearer: &Bearer,
        names: &[String],
        pins: Option<&std::collections::BTreeMap<String, String>>,
    ) -> Result<Option<Vec<ProviderProfile>>, GatewayError> {
        let mut found = Vec::with_capacity(names.len());
        for p in names {
            let (rec, profile) = match providers::read(&self.gateway, bearer, p).await {
                Ok(read) => read,
                Err((providers::Miss::Gateway(e), _)) if e != GatewayError::NotFound => {
                    return Err(e)
                }
                Err(_) => return Ok(None),
            };
            let now = providers::config_digest(p, &rec, &profile).ok();
            if now.is_none() || pins.is_some_and(|pins| now.as_ref() != pins.get(p)) {
                tracing::warn!(provider = %p, "providerNotTheApprovedOne");
                return Ok(None);
            }
            found.push(profile);
        }
        Ok(Some(found))
    }

    /// `delete`. The desk's id is read first and handed to `note` (the
    /// operation record keeps it) BEFORE the delete is sent, so the release
    /// can say which sandbox is gone even after a restart.
    pub async fn delete(&self, a: &Admitted, name: &str, notes: &dyn Notes) -> Answer {
        let bearer = match self.bearer(a).await {
            Ok(b) => b,
            Err(answer) => return answer,
        };
        if let Err(answer) = self.claim(a, name).await {
            return answer;
        }
        let id = match self.gateway.sandbox(&bearer, name).await {
            Ok(Some(sb)) => sb.metadata.map(|m| m.id).unwrap_or_default(),
            Ok(None) => return self.refuse_claimed(a, name, Code::DeskNotFound).await,
            Err(e) => {
                return self
                    .conclude(a, name, Outcome::Refused, None, self.read_failed(&e))
                    .await;
            }
        };
        // No discovery permit outlives its desk: removed before the delete
        // is sent, under the claim (a permit is only written under it).
        if let Err(why) = self.drop_permits(name, &id) {
            tracing::error!(desk = %name, why, "discoveryPermitNotRemoved");
            return self.refuse_claimed(a, name, Code::BackendUnavailable).await;
        }
        if !notes.backend_id(&id) {
            return self.refuse_claimed(a, name, Code::BackendUnavailable).await;
        }
        self.delete_send(a, &bearer, name, id, Some(notes)).await
    }

    async fn delete_send(
        &self,
        a: &Admitted,
        bearer: &Bearer,
        name: &str,
        id: String,
        send: Option<&dyn Notes>,
    ) -> Answer {
        // `None`: a read-back only (a settle marker said the change stopped),
        // nothing is sent. Otherwise noted durably first: not noted, not sent.
        if let Some(notes) = send {
            if !notes.sending() {
                return self.not_noted(a, name, notes).await;
            }
            let sent = self
                .gateway
                .delete(bearer, name, &a.verified().request_id)
                .await;
            notes.sent();
            if let Err(e) = sent {
                return self.change_failed(a, name, e, notes.reissue()).await;
            }
        }
        match self.settle(a, bearer, name, |d| d.is_none()).await {
            Ok(Some(None)) => {
                let rb = ReadBack::Deleted { sandbox_id: id };
                self.conclude(
                    a,
                    name,
                    Outcome::Ready,
                    Some(&rb),
                    Answer::ready(DeskFacts::default()),
                )
                .await
            }
            // Still there after a settle marker: the delete stopped without
            // removing it.
            Ok(None) if send.is_none() => {
                self.conclude(a, name, Outcome::Unknown, None, Answer::unknown())
                    .await
            }
            // Still there, or not readable: the delete may still finish.
            _ => Answer::running(&a.verified().request_id),
        }
    }

    /// `stop` or `start`.
    pub async fn stop_or_start(
        &self,
        a: &Admitted,
        name: &str,
        start: bool,
        notes: &dyn Notes,
    ) -> Answer {
        let bearer = match self.bearer(a).await {
            Ok(b) => b,
            Err(answer) => return answer,
        };
        let pinned = match self.claim(a, name).await {
            Ok(_) => None,
            // Only a stop has another way, and only past a job's hold.
            Err(answer) if !start && answer.code == Some(Code::DeskBusy) => {
                match self.claim_held_stop(a, name, notes).await {
                    Ok(id) => Some(id),
                    Err(answer) => return answer,
                }
            }
            Err(answer) => return answer,
        };
        self.stop_or_start_send(a, &bearer, name, start, pinned.as_deref(), Some(notes))
            .await
    }

    /// The stop of a desk an interrupted job holds: the one sandbox id it may
    /// stop, noted durably, so a recovery of this stop is held to it too. The
    /// Enclave decides; any refusal is `DESK_BUSY`, as without this claim.
    async fn claim_held_stop(
        &self,
        a: &Admitted,
        desk: &str,
        notes: &dyn Notes,
    ) -> Result<String, Answer> {
        let v = a.verified();
        match self
            .claims
            .stop_claim(desk, &v.request_id, &v.operation_id)
            .await
        {
            Ok(id) if notes.backend_id(&id) => Ok(id),
            // Claimed and not noted, or perhaps claimed with the answer lost:
            // nothing was sent, and the claim's release is owed.
            Ok(_) | Err(ClaimError::Unavailable(_)) => {
                Err(self.refuse_claimed(a, desk, Code::BackendUnavailable).await)
            }
            Err(ClaimError::Refused(code)) => {
                tracing::info!(request_id = %v.request_id, desk, code, "heldDeskNotStopped");
                Err(refused(Code::DeskBusy))
            }
        }
    }

    /// Whether `sb` is the sandbox a stop of a held desk is pinned to.
    fn is_pinned(sb: &Sandbox, pinned: Option<&str>) -> bool {
        pinned.is_none_or(|id| sb.metadata.as_ref().is_some_and(|m| m.id == id))
    }

    /// What a start holds its desk to: its grant's CPU and memory limit, or, for a settle marker's read-back (which
    /// has no grant), what its operation record kept of it.
    fn start_rule(a: &Admitted) -> StartRule {
        use crate::token::RecordedStart;
        if let Ok(g) = enforce::grant(a.verified().grant.as_ref()) {
            return g.resources.map_or(StartRule::NoLimit, StartRule::Within);
        }
        match a.verified().recorded_start {
            RecordedStart::Limited(c) => StartRule::Within(c),
            RecordedStart::Unlimited | RecordedStart::NotGiven => StartRule::NoLimit,
            RecordedStart::Unknown => StartRule::Unknown,
        }
    }

    /// The desk holds exactly a limit this contract states, inside `ceiling`.
    fn held_within(sb: &Sandbox, ceiling: &crate::resources::Ceiling) -> bool {
        matches!(crate::resources::Held::of(sb), crate::resources::Held::Limit(r) if r.within(ceiling))
    }

    async fn stop_or_start_send(
        &self,
        a: &Admitted,
        bearer: &Bearer,
        name: &str,
        start: bool,
        pinned: Option<&str>,
        send: Option<&dyn Notes>,
    ) -> Answer {
        // `None`: a read-back only (a settle marker said the change stopped),
        // nothing is sent. Otherwise noted durably first: not noted, not sent.
        if let Some(notes) = send {
            // Under a grant with a CPU and memory limit (a server's, and every grant a create needs), a desk is
            // started only while it holds a limit inside that grant: read after the claim, so nothing else changes
            // the desk between this read and the send. A desk that lost its limit, holds a larger one, or is not
            // there is refused; a re-issue that finds it so stays unresolved, never sent. Only a grant with no
            // limit starts a desk made before limits.
            if start {
                if let StartRule::Within(ceiling) = Self::start_rule(a) {
                    let held = match self.gateway.sandbox(bearer, name).await {
                        Ok(Some(sb)) => Self::held_within(&sb, &ceiling),
                        Ok(None) => {
                            if notes.reissue() {
                                return Answer::running(&a.verified().request_id);
                            }
                            return self.refuse_claimed(a, name, Code::DeskNotFound).await;
                        }
                        Err(e) => {
                            let code = self.read_refusal(&e);
                            if notes.reissue() {
                                return Answer::running(&a.verified().request_id);
                            }
                            return self.refuse_claimed(a, name, code).await;
                        }
                    };
                    if !held {
                        if notes.reissue() {
                            return Answer::running(&a.verified().request_id);
                        }
                        return self
                            .refuse_claimed(a, name, Code::ConstraintResources)
                            .await;
                    }
                }
                // Asked last, and again before a re-issue: the gateway takes
                // a start it cannot finish, and the desk can then be neither
                // started, stopped nor deleted.
                let code = match self.gateway.configuration_admitted(bearer, name).await {
                    Ok(true) => None,
                    Ok(false) => {
                        tracing::warn!(request_id = %a.verified().request_id, desk = name, "deskConfigurationNotAdmitted");
                        Some(Code::BackendRefused)
                    }
                    Err(e) => Some(self.read_refusal(&e)),
                };
                if let Some(code) = code {
                    if notes.reissue() {
                        return Answer::running(&a.verified().request_id);
                    }
                    return self.refuse_claimed(a, name, code).await;
                }
            }
            // The stop of a held desk goes to the sandbox the job was admitted
            // on, or nowhere: read after its claim, which keeps every other
            // change off the desk until this one is settled.
            if pinned.is_some() {
                let code = match self.gateway.sandbox(bearer, name).await {
                    Ok(Some(sb)) if Self::is_pinned(&sb, pinned) => None,
                    Ok(Some(_)) => Some(Code::DeskBusy),
                    Ok(None) => Some(Code::DeskNotFound),
                    Err(e) => Some(self.read_refusal(&e)),
                };
                if let Some(code) = code {
                    if notes.reissue() {
                        return Answer::running(&a.verified().request_id);
                    }
                    return self.refuse_claimed(a, name, code).await;
                }
            }
            if !notes.sending() {
                return self.not_noted(a, name, notes).await;
            }
            let sent = self
                .gateway
                .stop_or_start(bearer, name, &a.verified().request_id, start)
                .await;
            notes.sent();
            if let Err(e) = sent {
                return self.change_failed(a, name, e, notes.reissue()).await;
            }
        }
        let want = if start {
            SandboxPhase::Ready
        } else {
            SandboxPhase::Stopped
        };
        let read = self
            .settle(a, bearer, name, |d| {
                d.is_some_and(|(sb, _)| phase_is(sb, want) && Self::is_pinned(sb, pinned))
            })
            .await;
        // A start never readies a desk whose limit this contract cannot
        // state. Under a grant with a limit, it readies only a desk that still
        // holds one inside it; only under a grant with none does a desk made
        // before limits were required start as it always did.
        let rule = if start {
            Self::start_rule(a)
        } else {
            StartRule::NoLimit
        };
        self.finish(
            a,
            name,
            read,
            |sb, _| {
                phase_is(sb, want)
                    && Self::is_pinned(sb, pinned)
                    && (!start
                        || match &rule {
                            StartRule::Within(c) => Self::held_within(sb, c),
                            StartRule::NoLimit => {
                                crate::resources::Held::of(sb) != crate::resources::Held::Other
                            }
                            StartRule::Unknown => false,
                        })
            },
            false,
            bearer,
            send.is_none(),
        )
        .await
    }

    /// `policy_set`, held to the desk's CREATION policy and the grant.
    pub async fn policy_set(
        &self,
        a: &Admitted,
        name: &str,
        body: &enforce::PolicySetBody,
        notes: &dyn Notes,
    ) -> Answer {
        let Ok(expected) = body.expected_resource_version.parse::<u64>() else {
            return refused(Code::RequestInvalid);
        };
        let grant = match enforce::grant(a.verified().grant.as_ref()) {
            Ok(g) => g,
            Err(code) => return refused(code),
        };
        let bearer = match self.bearer(a).await {
            Ok(b) => b,
            Err(answer) => return answer,
        };
        if let Err(answer) = self.claim(a, name).await {
            return answer;
        }
        // The baseline is the policy the desk was CREATED with: `spec.policy`,
        // which a policy change never moves; the live policy is its revision.
        let sb = match self.gateway.sandbox(&bearer, name).await {
            Ok(Some(sb)) => sb,
            Ok(None) => return self.refuse_claimed(a, name, Code::DeskNotFound).await,
            Err(e) => {
                return self
                    .conclude(a, name, Outcome::Refused, None, self.read_failed(&e))
                    .await;
            }
        };
        let next = match enforce::policy_change(&grant, &created_with(&sb), &body.policy) {
            Ok(p) => p,
            Err(code) => return self.refuse_claimed(a, name, code).await,
        };
        if protected::hooked(&next) {
            // The providers judged below are the ones the desk holds at the
            // version the change is sent at: the gateway refuses it at any other.
            if sb.metadata.as_ref().map(|m| m.resource_version) != Some(expected) {
                return self.refuse_claimed(a, name, Code::VersionConflict).await;
            }
            match self.hook_covers(&bearer, &sb, &next, Some(&grant)).await {
                Ok(Ok(())) => {}
                Ok(Err(code)) => return self.refuse_claimed(a, name, code).await,
                Err(e) => {
                    return self
                        .conclude(a, name, Outcome::Refused, None, self.read_failed(&e))
                        .await;
                }
            }
        }
        let Some(policy) = message::<SandboxPolicy>(POLICY, &next) else {
            return self.refuse_claimed(a, name, Code::RequestInvalid).await;
        };
        self.policy_send(a, &bearer, name, policy, expected, Some(notes))
            .await
    }

    /// The step hook of the protected policy `next` covers exactly what the
    /// desk `sb` reaches with it, its providers' hosts included. With a
    /// `grant`, each provider must also be as the grant pins it.
    async fn hook_covers(
        &self,
        bearer: &Bearer,
        sb: &Sandbox,
        next: &Value,
        grant: Option<&crate::constraints::DeskConstraints>,
    ) -> Result<Result<(), Code>, GatewayError> {
        let names = sb.spec.as_ref().map_or(&[][..], |s| &s.providers);
        let pins = grant.map(|g| &g.provider_config_digests);
        Ok(match self.profiles(bearer, names, pins).await? {
            Some(profiles) => protected::covers(next, &profiles),
            None => Err(Code::ConstraintProviderConfigDigests),
        })
    }

    /// A stored policy change may be sent again: an ordinary one as it was
    /// admitted; a protected one, or one for a protected desk, only while it
    /// still passes every check its first send passed.
    async fn may_resend(&self, a: &Admitted, bearer: &Bearer, desk: &str, next: &Value) -> bool {
        let Ok(Some(sb)) = self.gateway.sandbox(bearer, desk).await else {
            return false;
        };
        let base = created_with(&sb);
        if !protected::hooked(next) && !protected::hooked(&base) {
            return true;
        }
        let Ok(grant) = enforce::grant(a.verified().grant.as_ref()) else {
            return false;
        };
        enforce::policy_change(&grant, &base, next).is_ok()
            && matches!(
                self.hook_covers(bearer, &sb, next, Some(&grant)).await,
                Ok(Ok(()))
            )
    }

    async fn policy_send(
        &self,
        a: &Admitted,
        bearer: &Bearer,
        name: &str,
        policy: SandboxPolicy,
        expected: u64,
        send: Option<&dyn Notes>,
    ) -> Answer {
        let want = message_digest(POLICY, &policy);
        let protected = message_json(POLICY, &policy).filter(protected::hooked);
        // `None`: a read-back only (a settle marker said the change stopped),
        // nothing is sent. Otherwise noted durably first: not noted, not sent.
        if let Some(notes) = send {
            if !notes.sending() {
                return self.not_noted(a, name, notes).await;
            }
            let sent = self
                .gateway
                .set_policy(bearer, name, policy, expected, &a.verified().request_id)
                .await;
            notes.sent();
            if let Err(e) = sent {
                return self.change_failed(a, name, e, notes.reissue()).await;
            }
        }
        let read = self
            .settle(a, bearer, name, |d| {
                d.is_some_and(|(_, f)| f.policy_digest.is_some() && f.policy_digest == want)
            })
            .await;
        // A provider changed while the policy was: read again now it is loaded.
        let (read, covered) = match (&read, &protected) {
            (Ok(Some(Some((sb, _)))), Some(next)) => {
                match self.hook_covers(bearer, sb, next, None).await {
                    Ok(c) => (read, c.is_ok()),
                    Err(e) => (Err(e), false),
                }
            }
            _ => (read, true),
        };
        self.finish(
            a,
            name,
            read,
            |_, f| f.policy_digest == want && covered,
            false,
            bearer,
            send.is_none(),
        )
        .await
    }

    /// `provider_detach`: never a provider the desk's agent requires.
    pub async fn detach(
        &self,
        a: &Admitted,
        name: &str,
        provider: &str,
        expected_resource_version: &str,
        notes: &dyn Notes,
    ) -> Answer {
        let Ok(expected) = expected_resource_version.parse::<u64>() else {
            return refused(Code::RequestInvalid);
        };
        let bearer = match self.bearer(a).await {
            Ok(b) => b,
            Err(answer) => return answer,
        };
        let required = match self.claim(a, name).await {
            Ok(r) => r,
            Err(answer) => return answer,
        };
        // An Enclave that names no required providers cannot say this one is
        // not required: refused, never assumed (fails closed).
        let Some(required) = required else {
            return self.refuse_claimed(a, name, Code::BackendRefused).await;
        };
        if required.iter().any(|r| r == provider) {
            return self
                .refuse_claimed(a, name, Code::DeskProviderRequired)
                .await;
        }
        self.detach_send(a, &bearer, name, provider, expected, Some(notes))
            .await
    }

    async fn detach_send(
        &self,
        a: &Admitted,
        bearer: &Bearer,
        name: &str,
        provider: &str,
        expected: u64,
        send: Option<&dyn Notes>,
    ) -> Answer {
        // `None`: a read-back only (a settle marker said the change stopped),
        // nothing is sent. Otherwise noted durably first: not noted, not sent.
        if let Some(notes) = send {
            if !notes.sending() {
                return self.not_noted(a, name, notes).await;
            }
            let sent = self
                .gateway
                .detach(bearer, name, provider, expected, &a.verified().request_id)
                .await;
            notes.sent();
            if let Err(e) = sent {
                return self.change_failed(a, name, e, notes.reissue()).await;
            }
        }
        let gone = |f: &DeskFacts| {
            f.providers
                .as_ref()
                .is_some_and(|p| !p.iter().any(|x| x == provider))
        };
        let read = self
            .settle(a, bearer, name, |d| d.is_some_and(|(_, f)| gone(f)))
            .await;
        self.finish(a, name, read, |_, f| gone(f), true, bearer, send.is_none())
            .await
    }

    /// The backend's id for `name` now, read with the call's own token:
    /// `Ok(None)` when the gateway says it is not there, `Err` when it could
    /// not be asked (never taken for "not there").
    pub async fn desk_now(&self, a: &Admitted, name: &str) -> Result<Option<String>, ()> {
        let bearer = self.bearer(a).await.map_err(|_| ())?;
        match self.gateway.sandbox(&bearer, name).await {
            // There, but naming no id: it cannot be matched, and it is not absent.
            Ok(Some(sb)) => sb
                .metadata
                .map(|m| m.id)
                .filter(|id| !id.is_empty())
                .map(Some)
                .ok_or(()),
            Ok(None) => Ok(None),
            Err(_) => Err(()),
        }
    }

    /// A create proven never applied: refused `NOT_APPLIED`, the claim
    /// released `refused` (nothing changed).
    pub async fn not_applied(&self, a: &Admitted, desk: &str) -> Answer {
        self.refuse_claimed(a, desk, Code::NotApplied).await
    }

    /// RE-ISSUE a stored change under the claim it already holds:
    /// the same request, built the same way from its stored body, under its
    /// own request id, so the gateway replays its recorded success (or
    /// answers UNCERTAIN) and never applies it twice. `a` comes from the
    /// stored token, re-checked (`Admitted::for_recovery`).
    #[allow(clippy::too_many_arguments)]
    pub async fn reissue(
        &self,
        a: &Admitted,
        notes: &dyn Notes,
        operation: crate::routes::Operation,
        desk: &str,
        provider: Option<&str>,
        body: &[u8],
        backend_id: Option<&str>,
    ) -> Answer {
        self.recover(a, operation, desk, provider, body, backend_id, Some(notes))
            .await
    }

    /// READ BACK a stored change a settle marker says has stopped: NOTHING is
    /// sent; the read-back alone decides, and the claim is released. `a` may
    /// be a read-back admission (`Admitted::for_read_back`), with no token.
    pub async fn read_back(
        &self,
        a: &Admitted,
        operation: crate::routes::Operation,
        desk: &str,
        provider: Option<&str>,
        body: &[u8],
        backend_id: Option<&str>,
    ) -> Answer {
        self.recover(a, operation, desk, provider, body, backend_id, None)
            .await
    }

    /// Both, as the first attempt concludes: the checks that read the desk
    /// live are skipped (they decided at admission, and the desk may already
    /// show the change). Anything it cannot rebuild stays `running`, the
    /// claim held.
    #[allow(clippy::too_many_arguments)]
    async fn recover(
        &self,
        a: &Admitted,
        operation: crate::routes::Operation,
        desk: &str,
        provider: Option<&str>,
        body: &[u8],
        backend_id: Option<&str>,
        send: Option<&dyn Notes>,
    ) -> Answer {
        use crate::routes::Operation;
        let bearer = match self.bearer(a).await {
            Ok(b) => b,
            // No token now: nothing was sent; the change stays running.
            Err(_) => return Answer::running(&a.verified().request_id),
        };
        match operation {
            Operation::Create => {
                let Ok(b) = enforce::body::<enforce::CreateBody>(body) else {
                    return Answer::running(&a.verified().request_id);
                };
                // Only a re-issue needs the policy, from the grant: a read-back
                // sends nothing (and its admission carries no grant).
                let policy = enforce::grant(a.verified().grant.as_ref())
                    .ok()
                    .and_then(|g| enforce::recheck(&g, &b).ok())
                    .and_then(|p| message::<SandboxPolicy>(POLICY, &p));
                self.create_send(a, &bearer, &b, policy, send).await
            }
            Operation::Delete => match backend_id {
                Some(id) => {
                    self.delete_send(a, &bearer, desk, id.to_string(), send)
                        .await
                }
                // Its id was never noted: only the host procedure settles it.
                None => Answer::running(&a.verified().request_id),
            },
            // Only the stop of a held desk noted an id: it stays held to it.
            Operation::Stop => {
                self.stop_or_start_send(a, &bearer, desk, false, backend_id, send)
                    .await
            }
            Operation::Start => {
                self.stop_or_start_send(a, &bearer, desk, true, None, send)
                    .await
            }
            Operation::PolicySet => {
                let parsed = enforce::body::<enforce::PolicySetBody>(body)
                    .ok()
                    .and_then(|p| {
                        let expected = p.expected_resource_version.parse::<u64>().ok()?;
                        let next = crate::normalize::canonical(POLICY, &p.policy)?;
                        Some((message::<SandboxPolicy>(POLICY, &next)?, expected))
                    });
                match parsed {
                    Some((policy, expected)) => {
                        let next = message_json(POLICY, &policy).unwrap_or(Value::Null);
                        if send.is_some() && !self.may_resend(a, &bearer, desk, &next).await {
                            return Answer::running(&a.verified().request_id);
                        }
                        self.policy_send(a, &bearer, desk, policy, expected, send)
                            .await
                    }
                    None => Answer::running(&a.verified().request_id),
                }
            }
            Operation::ProviderDetach => {
                let expected = serde_json::from_slice::<Value>(body).ok().and_then(|v| {
                    v["expected_resource_version"]
                        .as_str()
                        .and_then(|s| s.parse::<u64>().ok())
                });
                match (provider, expected) {
                    (Some(p), Some(e)) => self.detach_send(a, &bearer, desk, p, e, send).await,
                    _ => Answer::running(&a.verified().request_id),
                }
            }
            Operation::ApprovalMode => self.approval_recover(a, &bearer, desk, body, send).await,
            _ => Answer::running(&a.verified().request_id),
        }
    }
}

/// The policy the desk was created with, in canonical form.
fn created_with(sb: &Sandbox) -> Value {
    sb.spec
        .as_ref()
        .and_then(|s| s.policy.as_ref())
        .and_then(|p| message_json(POLICY, p))
        .unwrap_or(Value::Null)
}

fn phase_is(sb: &Sandbox, want: SandboxPhase) -> bool {
    sb.status
        .as_ref()
        .is_some_and(|st| SandboxPhase::try_from(st.phase) == Ok(want))
}

/// A lowercase hyphenated UUID, as the contract's `backend_id` is.
fn is_uuid(s: &str) -> bool {
    uuid::Uuid::parse_str(s).is_ok_and(|u| u.hyphenated().to_string() == s)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
#[path = "driver_tests.rs"]
pub(crate) mod tests;

/// `approval_mode` and `discovery_evidence`.
#[path = "discovery.rs"]
pub(crate) mod discovery;

/// `grant_facts`.
#[path = "grant_facts.rs"]
pub(crate) mod grant_facts;

/// A policy document is sent only when its JSON is at most [`crate::answer::POLICY_MAX_BYTES`] (contracts 0.75.0,
/// `result.policy`); a larger one is left out and its digest still names it.
fn within_policy_bound(v: &Value) -> bool {
    serde_json::to_vec(v).is_ok_and(|b| b.len() <= crate::answer::POLICY_MAX_BYTES)
}

/// How long a change is read back, against a gateway that takes its time.
#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
#[path = "driver_settle_tests.rs"]
mod settle_tests;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
#[path = "driver_policy_read_tests.rs"]
mod policy_read_tests;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
#[path = "driver_protected_tests.rs"]
mod protected_tests;
