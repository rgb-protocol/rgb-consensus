// RGB Consensus Library: consensus layer for RGB smart contracts.
//
// SPDX-License-Identifier: Apache-2.0
//
// Written in 2019-2024 by
//     Dr Maxim Orlovsky <orlovsky@lnp-bp.org>
//
// Copyright (C) 2019-2024 LNP/BP Standards Association. All rights reserved.
// Copyright (C) 2019-2024 Dr Maxim Orlovsky. All rights reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::num::NonZeroU32;
use std::rc::Rc;

use amplify::confinement::Collection;
use bitcoin::{Transaction as Tx, Txid};

use super::status::{Failure, Warning};
use super::{CheckedConsignment, ConsignmentApi, DbcError, DbcProof, Status};
use crate::assignments::RevealedAssign;
use crate::commit_verify::mpc;
use crate::dbc::Proof;
use crate::operation::seal::ExposedSeal;
use crate::seals::txout::{VerifyError, Witness};
use crate::txout::BlindSeal;
use crate::validation::{EAnchor, OpsDag, SchemaRules, SpvProof};
use crate::vm::{Claim, ContractStateAccess, ContractStateEvolve, OrdOpRef, WitnessOrd};
use crate::{
    AssignmentType, Assignments, BundleId, ChainNet, ContractId, KnownTransition, Layer1, OpId,
    Operation, Opout, RevealedState, TransitionBundle,
};

/// Error validating a consignment.
#[derive(Clone, PartialEq, Eq, Debug, Display, Error, From)]
#[display(doc_comments)]
#[cfg_attr(
    feature = "serde",
    derive(Serialize, Deserialize),
    serde(crate = "serde_crate", rename_all = "camelCase")
)]
#[allow(clippy::large_enum_variant)]
pub enum ValidationError {
    /// detected a failure that makes the consignment invalid
    InvalidConsignment(Failure),
    /// a likely temporary error occurred during validation
    ResolverError(WitnessResolverError),
    /// a resolution was reported for witness {0}, which this validation is not waiting on
    UnknownWitness(Txid),
    /// a resolution was reported for a claim this validation is not waiting on
    UnknownClaim,
    /// {0} claim(s) await confirmation, which a witness resolver cannot provide
    PendingClaims(usize),
}

/// Error resolving witness.
#[derive(Clone, PartialEq, Eq, Debug, Display, Error, From)]
#[display(doc_comments)]
#[cfg_attr(
    feature = "serde",
    derive(Serialize, Deserialize),
    serde(crate = "serde_crate", rename_all = "camelCase")
)]
pub enum WitnessResolverError {
    /// actual witness id {actual} doesn't match expected id {expected}.
    IdMismatch { actual: Txid, expected: Txid },
    /// unable to retrieve information from the resolver (TXID: {0:?}), {1}
    ResolverIssue(Option<Txid>, String),
    /// resolver returned invalid data
    InvalidResolverData,
    /// resolver is for another chain-network pair
    WrongChainNet,
    /// operation is not supported by this resolver
    NotSupported,
    /// the best chain has no block at height {0}
    NoBlockAtHeight(NonZeroU32),
}

/// Trait to provide the [`WitnessOrd`] for a specific TX.
pub trait WitnessOrdProvider {
    /// Provide the [`WitnessOrd`] for a TX with the given `witness_id`.
    fn witness_ord(&self, witness_id: Txid) -> Result<WitnessOrd, WitnessResolverError>;
}

/// Trait to resolve a witness TX.
pub trait ResolveWitness {
    /// Provide the [`WitnessStatus`] for a TX with the given `witness_id`.
    fn resolve_witness(&self, witness_id: Txid) -> Result<WitnessStatus, WitnessResolverError>;

    /// Fetch the header of the block at `height` in the best chain. Used by the
    /// validator to verify SPV proofs without retrieving the witness TX itself.
    ///
    /// The returned header must be the one at `height` in the best known chain:
    /// this is what an SPV proof is checked against, so a resolver which serves a
    /// header from a stale block would accept proofs a reorg has invalidated.
    ///
    /// Returns `Err(NoBlockAtHeight)` when the best chain has no block at
    /// `height`, i.e. it is beyond the tip: a resolver must tell this apart from
    /// a failure to fetch the header, as it is a fact about the height being
    /// asked for (e.g. the one of an SPV proof) and not about the resolver.
    ///
    /// Returns `Err(NotSupported)` by default; resolvers that support header
    /// fetching should override this method.
    fn get_block_header(
        &self,
        _height: NonZeroU32,
    ) -> Result<bitcoin::block::Header, WitnessResolverError> {
        Err(WitnessResolverError::NotSupported)
    }

    /// Check that the resolver works with the expected [`ChainNet`].
    fn check_chain_net(&self, chain_net: ChainNet) -> Result<(), WitnessResolverError>;
}

/// Resolve status of a witness TX.
#[derive(Clone, PartialEq, Eq, Hash, Debug, Display, From)]
#[display(doc_comments)]
#[cfg_attr(
    feature = "serde",
    derive(Serialize, Deserialize),
    serde(crate = "serde_crate", rename_all = "camelCase")
)]
pub enum WitnessStatus {
    /// TX has not been found.
    Unresolved,
    /// TX has been found.
    Resolved(Tx, WitnessOrd),
}

impl WitnessStatus {
    /// Return the [`WitnessOrd`] for this [`WitnessStatus`].
    pub fn witness_ord(&self) -> WitnessOrd {
        match self {
            Self::Unresolved => WitnessOrd::Archived,
            Self::Resolved(_, ord) => *ord,
        }
    }
}

impl<T: ResolveWitness> ResolveWitness for &T {
    fn resolve_witness(&self, witness_id: Txid) -> Result<WitnessStatus, WitnessResolverError> {
        ResolveWitness::resolve_witness(*self, witness_id)
    }

    fn get_block_header(
        &self,
        height: NonZeroU32,
    ) -> Result<bitcoin::block::Header, WitnessResolverError> {
        ResolveWitness::get_block_header(*self, height)
    }

    fn check_chain_net(&self, chain_net: ChainNet) -> Result<(), WitnessResolverError> {
        ResolveWitness::check_chain_net(*self, chain_net)
    }
}

/// A resolver checked against the contract's chain-network pair.
///
/// Only [`PendingValidation::check_resolver`] hands one out, so a
/// [`WitnessTask`] cannot be resolved against a resolver nobody checked. It also
/// verifies that every witness the resolver returns has the id that was asked
/// for.
pub struct CheckedWitnessResolver<R: ResolveWitness> {
    inner: R,
}

impl<R: ResolveWitness> ResolveWitness for CheckedWitnessResolver<R> {
    #[inline]
    fn resolve_witness(&self, witness_id: Txid) -> Result<WitnessStatus, WitnessResolverError> {
        let witness_status = self.inner.resolve_witness(witness_id)?;
        if let WitnessStatus::Resolved(tx, _ord) = &witness_status {
            let actual_id = tx.compute_txid();
            if actual_id != witness_id {
                return Err(WitnessResolverError::IdMismatch {
                    actual: actual_id,
                    expected: witness_id,
                });
            }
        }
        Ok(witness_status)
    }

    fn get_block_header(
        &self,
        height: NonZeroU32,
    ) -> Result<bitcoin::block::Header, WitnessResolverError> {
        self.inner.get_block_header(height)
    }

    fn check_chain_net(&self, chain_net: ChainNet) -> Result<(), WitnessResolverError> {
        self.inner.check_chain_net(chain_net)
    }
}

#[derive(Clone, Debug, Default)]
pub struct ValidationConfig {
    pub chain_net: ChainNet,
    pub safe_height: Option<NonZeroU32>,
    pub build_ops_dag: bool,
}

/// A witness transaction the validation is still waiting on.
///
/// Self-contained on purpose: it carries everything [`Self::resolve`] needs, so
/// it can be handed to a worker thread, queued, or persisted while validation
/// carries on elsewhere. Nothing here borrows the consignment.
#[derive(Clone, Eq, PartialEq, Debug)]
#[cfg_attr(
    feature = "serde",
    derive(Serialize, Deserialize),
    serde(crate = "serde_crate", rename_all = "camelCase")
)]
pub struct WitnessTask {
    /// Bundle that anchors to this witness.
    pub bundle_id: BundleId,
    /// Id of the witness transaction.
    pub txid: Txid,
    /// SPV proof shipped with the bundle, if any.
    pub spv_proof: Option<SpvProof>,
    /// Layer 1 the witness lives on, taken from the contract's chain-net.
    pub layer1: Layer1,
}

/// The answer for one [`WitnessTask`], plus any warning raised while getting it.
#[derive(Clone, Eq, PartialEq, Debug)]
#[cfg_attr(
    feature = "serde",
    derive(Serialize, Deserialize),
    serde(crate = "serde_crate", rename_all = "camelCase")
)]
pub struct WitnessResolution {
    /// Witness the answer is about.
    pub txid: Txid,
    /// Ordering the resolver reported.
    pub ord: WitnessOrd,
    /// Raised when an SPV proof failed to verify and the plain resolver was
    /// used instead.
    pub warning: Option<Warning>,
}

impl WitnessTask {
    /// Resolves this witness against a resolver checked through
    /// [`PendingValidation::check_resolver`].
    ///
    /// Takes `&self`, so any number of tasks can be resolved concurrently.
    pub fn resolve<R: ResolveWitness>(
        &self,
        resolver: &CheckedWitnessResolver<R>,
    ) -> Result<WitnessResolution, ValidationError> {
        let mut warning = None;
        let mut beyond_tip = None;

        if let Some(spv_proof) = &self.spv_proof {
            match resolver.get_block_header(spv_proof.block_height) {
                Ok(header) => {
                    let witness_pos = spv_proof
                        .verified_pos(self.txid, &header, self.layer1)
                        .ok()
                        .flatten();
                    match witness_pos {
                        Some(witness_pos) => {
                            return Ok(WitnessResolution {
                                txid: self.txid,
                                ord: WitnessOrd::Mined(witness_pos),
                                warning: None,
                            });
                        }
                        // An invalid proof is not a reason to reject the consignment:
                        // a reorg can invalidate a proof the sender stored in good faith
                        // while the witness is still valid.
                        None => {
                            warning = Some(Warning::InvalidSpvProof(self.bundle_id, self.txid));
                        }
                    }
                }
                Err(WitnessResolverError::NotSupported) => { /* fall through to regular path */ }
                // The proof points beyond the tip: either it is bogus or the
                // resolver is behind the chain it was built on, which the
                // witness lookup below may tell.
                Err(WitnessResolverError::NoBlockAtHeight(_)) => beyond_tip = Some(spv_proof),
                Err(err) => return Err(ValidationError::ResolverError(err)),
            }
        }

        // No valid SPV proof: ask the resolver for the witness status.
        match resolver.resolve_witness(self.txid) {
            Err(err) => Err(ValidationError::ResolverError(err)),
            Ok(WitnessStatus::Resolved(_, ord)) if ord != WitnessOrd::Archived => {
                // Only a witness mined at another height tells the proof is
                // bogus, otherwise it cannot be checked yet, as if the resolver
                // served no headers.
                if beyond_tip.is_some_and(|spv_proof| spv_proof.contradicted_by(ord)) {
                    warning = Some(Warning::InvalidSpvProof(self.bundle_id, self.txid));
                }
                Ok(WitnessResolution {
                    txid: self.txid,
                    ord,
                    warning,
                })
            }
            _ => Err(ValidationError::InvalidConsignment(Failure::SealNoPubWitness(
                self.bundle_id,
                self.txid,
            ))),
        }
    }
}

/// What [`PendingValidation::resolve_witness`] recorded about a witness.
///
/// Consensus only *warns* about an unsafe witness, through
/// [`Warning::UnsafeHistory`], because it cannot know what a given caller
/// considers acceptable. Reporting the verdict per witness is what lets a
/// caller apply a stricter policy - stopping at the first unsafe one instead of
/// resolving the rest and reading the warning afterwards.
#[derive(Copy, Clone, Eq, PartialEq, Debug, Display)]
#[display(doc_comments)]
#[cfg_attr(
    feature = "serde",
    derive(Serialize, Deserialize),
    serde(crate = "serde_crate", rename_all = "camelCase")
)]
pub enum WitnessSafety {
    /// witness is within the configured safe height, or none was configured
    Safe,
    /// witness is mined above the safe height, or is not mined at all
    Unsafe,
}

/// A witness transaction phase 2 has to resolve, and the answer once it has
/// one.
///
/// A witness carries a single commitment, which commits to a single bundle per
/// contract, so there is one bundle per witness.
#[derive(Clone, Debug)]
#[cfg_attr(
    feature = "serde",
    derive(Serialize, Deserialize),
    serde(crate = "serde_crate", rename_all = "camelCase")
)]
struct PendingWitness {
    bundle_id: BundleId,
    spv_proof: Option<SpvProof>,
    ord: Option<WitnessOrd>,
}

/// Everything phase 1 established, and everything phase 2 still needs.
///
/// Produced by [`Validator::finish`] and consumed by [`Self::finalize`]. It owns
/// its data - no borrow of the consignment, the schema rules or the contract
/// state - so it can be held across an await, moved to another thread, or kept
/// while the caller decides whether resolving the witnesses is worth it at all.
///
/// Note it is deliberately *not* a [`Status`]: `Status::validity` reports
/// `Valid` whenever there are no warnings, and nothing here has been checked
/// against a chain yet. Only [`Self::finalize`] produces a `Status`.
#[derive(Clone, Debug)]
#[cfg_attr(
    feature = "serde",
    derive(Serialize, Deserialize),
    serde(crate = "serde_crate", rename_all = "camelCase")
)]
pub struct PendingValidation {
    /// Warnings raised so far.
    pub warnings: Vec<Warning>,
    /// The operations DAG, when `build_ops_dag` was set. It has no duplicated edges.
    pub ops_dag: Option<OpsDag>,

    chain_net: ChainNet,
    safe_height: Option<NonZeroU32>,
    // Keyed by witness txid: a transaction has one ordering.
    witnesses: BTreeMap<Txid, PendingWitness>,
    // Unique by construction, so confirming one is a move between the two.
    pending_claims: BTreeSet<Claim>,
    resolved_claims: BTreeSet<Claim>,
    unsafe_history: HashMap<u32, HashSet<Txid>>,
}

impl PendingValidation {
    /// The witnesses still waiting for an answer.
    pub fn unresolved_witnesses(&self) -> impl Iterator<Item = WitnessTask> + '_ {
        self.witnesses
            .iter()
            .filter(|(_, witness)| witness.ord.is_none())
            .map(|(txid, witness)| WitnessTask {
                bundle_id: witness.bundle_id,
                txid: *txid,
                spv_proof: witness.spv_proof.clone(),
                layer1: self.chain_net.layer1(),
            })
    }

    /// The claims still waiting to be confirmed.
    ///
    /// Consensus cannot resolve these itself: they reference systems it knows
    /// nothing about (e.g. a lock held by a bridge on another chain, such as in
    /// an EVM contract's state). Same convention as
    /// [`Self::unresolved_witnesses`]: after a partial failure this is exactly
    /// what is left.
    pub fn unresolved_claims(&self) -> impl Iterator<Item = &Claim> + '_ {
        self.pending_claims.iter()
    }

    /// Marks a claim as confirmed by the external system it refers to.
    ///
    /// Confirming the same claim twice is harmless; one the validation never
    /// asked about is an error.
    pub fn resolve_claim(&mut self, claim: &Claim) -> Result<(), ValidationError> {
        if let Some(claim) = self.pending_claims.take(claim) {
            self.resolved_claims.insert(claim);
        } else if !self.resolved_claims.contains(claim) {
            return Err(ValidationError::UnknownClaim);
        }
        Ok(())
    }

    /// Whether every witness has been resolved and every claim confirmed.
    pub fn is_resolved(&self) -> bool {
        self.witnesses.values().all(|witness| witness.ord.is_some())
            && self.pending_claims.is_empty()
    }

    /// Checks that `resolver` serves this contract's chain-network pair.
    ///
    /// A network round-trip on real indexers, so call it once per resolver and
    /// hand the result to every [`WitnessTask::resolve`]. [`Self::resolve_all`]
    /// does it for you.
    pub fn check_resolver<'r, R: ResolveWitness>(
        &self,
        resolver: &'r R,
    ) -> Result<CheckedWitnessResolver<&'r R>, ValidationError> {
        resolver
            .check_chain_net(self.chain_net)
            .map_err(ValidationError::ResolverError)?;
        Ok(CheckedWitnessResolver { inner: resolver })
    }

    /// Records the answer for one witness and applies the rules to it there and
    /// then.
    ///
    /// An archived witness fails here rather than at [`Self::finalize`], so the
    /// caller can stop instead of resolving the rest first. A rejected witness
    /// is left unresolved, so it keeps appearing in
    /// [`Self::unresolved_witnesses`]. A witness above
    /// `safe_height` is noted for the `UnsafeHistory` warning as it arrives, so
    /// a caller with a stricter policy than consensus can act on it
    /// immediately.
    ///
    /// Returns whether the witness is within `safe_height`, so a caller with a
    /// policy stricter than consensus' can stop here.
    pub fn resolve_witness(
        &mut self,
        res: WitnessResolution,
    ) -> Result<WitnessSafety, ValidationError> {
        let Some(witness) = self.witnesses.get_mut(&res.txid) else {
            return Err(ValidationError::UnknownWitness(res.txid));
        };
        if res.ord == WitnessOrd::Archived {
            return Err(ValidationError::InvalidConsignment(Failure::SealNoPubWitness(
                witness.bundle_id,
                res.txid,
            )));
        }
        witness.ord = Some(res.ord);
        let mut safety = WitnessSafety::Safe;
        if let Some(safe_height) = self.safe_height {
            match res.ord {
                WitnessOrd::Mined(witness_pos) => {
                    let witness_height = witness_pos.height();
                    if witness_height > safe_height {
                        self.unsafe_history
                            .entry(witness_height.into())
                            .or_default()
                            .insert(res.txid);
                        safety = WitnessSafety::Unsafe;
                    }
                }
                WitnessOrd::Tentative | WitnessOrd::Ignored => {
                    self.unsafe_history.entry(0).or_default().insert(res.txid);
                    safety = WitnessSafety::Unsafe;
                }
                WitnessOrd::Archived => unreachable!("archived witnesses are rejected above"),
            }
        }
        if let Some(warning) = res.warning {
            self.warnings.push(warning);
        }
        Ok(safety)
    }

    /// Resolves every outstanding witness sequentially.
    ///
    /// The convenience path. A caller wanting concurrency maps
    /// [`WitnessTask::resolve`] over [`Self::unresolved_witnesses`] instead and
    /// feeds the answers back through [`Self::resolve_witness`].
    pub fn resolve_all<R: ResolveWitness>(&mut self, resolver: &R) -> Result<(), ValidationError> {
        let resolver = self.check_resolver(resolver)?;
        let tasks = self.unresolved_witnesses().collect::<Vec<_>>();
        for task in tasks {
            let res = task.resolve(&resolver)?;
            // consensus policy is to warn and carry on; a caller wanting to stop
            // at the first unsafe witness drives the loop itself
            let _ = self.resolve_witness(res)?;
        }
        Ok(())
    }

    /// Phase 2: adjudicate and produce the status report.
    ///
    /// Consumes `self`, so it cannot be run twice.
    ///
    /// # Panics
    ///
    /// If a witness or a claim is still outstanding, see
    /// [`Self::is_resolved`]. That means the caller did not finish the protocol
    /// and says nothing about the consignment.
    pub fn finalize(mut self) -> Status {
        assert!(
            self.is_resolved(),
            "validation finalized with witnesses or claims still outstanding"
        );
        if self.safe_height.is_some() && !self.unsafe_history.is_empty() {
            self.warnings
                .push(Warning::UnsafeHistory(self.unsafe_history));
        }
        Status {
            warnings: self.warnings,
            tx_ord_map: self
                .witnesses
                .into_iter()
                .filter_map(|(txid, witness)| witness.ord.map(|ord| (txid, ord)))
                .collect(),
            ops_dag: self.ops_dag,
        }
    }
}

pub struct Validator<'consignment, S: ContractStateAccess + ContractStateEvolve, C: ConsignmentApi>
{
    consignment: CheckedConsignment<'consignment, C>,

    schema_rules: &'consignment SchemaRules,
    contract_id: ContractId,
    chain_net: ChainNet,

    contract_state: Rc<RefCell<S>>,

    input_opouts: RefCell<BTreeSet<Opout>>,

    opout_assigns: RefCell<BTreeMap<Opout, RevealedAssign>>,

    safe_height: Option<NonZeroU32>,
    ops_dag: Option<RefCell<OpsDag>>,

    // The bundles left to process, so the walk can be resumed.
    bundles: Box<
        dyn Iterator<
                Item = (
                    &'consignment TransitionBundle,
                    &'consignment EAnchor,
                    &'consignment Tx,
                    Option<&'consignment SpvProof>,
                ),
            > + 'consignment,
    >,
    witnesses: BTreeMap<Txid, PendingWitness>,

    pending_claims: RefCell<BTreeSet<Claim>>,
}

impl<'consignment, S: ContractStateAccess + ContractStateEvolve, C: ConsignmentApi>
    Validator<'consignment, S, C>
{
    fn init(
        consignment: &'consignment C,
        schema_rules: &'consignment SchemaRules,
        context: S::Context<'_>,
        validation_config: &ValidationConfig,
    ) -> Self {
        let consignment = CheckedConsignment::new(consignment);

        // Frequently used computation-heavy data
        let genesis = consignment.genesis();
        let contract_id = genesis.contract_id();
        let chain_net = genesis.chain_net;

        let input_opouts = RefCell::new(BTreeSet::<Opout>::new());

        let opout_assigns = RefCell::new(BTreeMap::<Opout, RevealedAssign>::new());

        let mut ops_dag = None;
        if validation_config.build_ops_dag {
            ops_dag = Some(RefCell::new(OpsDag::new()));
        }

        let bundles = Box::new(consignment.bundles_info_ref());

        Self {
            consignment,
            schema_rules,
            contract_id,
            chain_net,
            input_opouts,
            opout_assigns,
            contract_state: Rc::new(RefCell::new(S::init(context))),
            safe_height: validation_config.safe_height,
            ops_dag,
            bundles,
            witnesses: BTreeMap::new(),
            pending_claims: RefCell::new(BTreeSet::new()),
        }
    }

    /// Validation procedure takes a schema object, root schema (if any),
    /// resolver function returning transaction and its fee for a given
    /// transaction id, and returns a validation object listing all detected
    /// failures, warnings and additional information.
    ///
    /// When `build_ops_dag` is set, the DAG has no duplicated edges.
    pub fn validate<R: ResolveWitness>(
        consignment: &'consignment C,
        schema_rules: &'consignment SchemaRules,
        resolver: &R,
        context: S::Context<'_>,
        validation_config: &ValidationConfig,
    ) -> Result<Status, ValidationError> {
        let mut pending =
            Self::validate_deterministic(consignment, schema_rules, context, validation_config)?;
        pending.resolve_all(resolver)?;
        // whether there are any depends on the consignment, so this is not for `finalize` to
        // panic on
        let claims = pending.unresolved_claims().count();
        if claims > 0 {
            return Err(ValidationError::PendingClaims(claims));
        }
        Ok(pending.finalize())
    }

    /// Runs the whole of phase 1 in one go.
    ///
    /// Equivalent to [`Self::start`] followed by [`Self::finish`]. Use those two
    /// directly to get hold of each witness as it is discovered.
    ///
    /// When `build_ops_dag` is set, the DAG has no duplicated edges.
    pub fn validate_deterministic(
        consignment: &'consignment C,
        schema_rules: &'consignment SchemaRules,
        context: S::Context<'_>,
        validation_config: &ValidationConfig,
    ) -> Result<PendingValidation, ValidationError> {
        Self::start(consignment, schema_rules, context, validation_config)?.finish()
    }

    /// Begins phase 1: validates the genesis and leaves the validator ready to
    /// walk the bundles.
    ///
    /// Nothing here touches a chain. Drive the walk with
    /// [`Self::next_bundle`], then close it with [`Self::finish`].
    pub fn start(
        consignment: &'consignment C,
        schema_rules: &'consignment SchemaRules,
        context: S::Context<'_>,
        validation_config: &ValidationConfig,
    ) -> Result<Self, ValidationError> {
        let mut validator = Self::init(consignment, schema_rules, context, validation_config);
        // If the chain-network pair doesn't match there is no point in validating the contract
        // since all witness transactions will be missed.
        if validator.chain_net != validation_config.chain_net {
            return Err(ValidationError::InvalidConsignment(Failure::ContractChainNetMismatch(
                validation_config.chain_net,
            )));
        }

        validator.validate_genesis()?;

        Ok(validator)
    }

    /// Validates the next bundle and hands back the validator together with the
    /// witness the bundle waits on.
    ///
    /// The task is `None` once every bundle has been visited; calling it again
    /// then is harmless. The task is returned as soon as the bundle it belongs to
    /// has been validated, so a caller can start resolving it while the remaining
    /// bundles are still being checked.
    ///
    /// The validator is handed back only if the bundle is valid, so the walk
    /// can't go on past a bundle that failed.
    ///
    /// ```
    /// # use rgbcore::validation::{ConsignmentApi, PendingValidation, ValidationError, Validator};
    /// # use rgbcore::vm::{ContractStateAccess, ContractStateEvolve};
    /// fn walk<S: ContractStateAccess + ContractStateEvolve, C: ConsignmentApi>(
    ///     mut validator: Validator<S, C>,
    /// ) -> Result<PendingValidation, ValidationError> {
    ///     loop {
    ///         let (next, task) = validator.next_bundle()?;
    ///         validator = next;
    ///         let Some(task) = task else { break };
    ///         // the witness of the task can be resolved from here on
    ///         let _ = task;
    ///     }
    ///     validator.finish()
    /// }
    /// ```
    pub fn next_bundle(mut self) -> Result<(Self, Option<WitnessTask>), ValidationError> {
        let Some((bundle, anchor, witness_tx, spv_proof)) = self.bundles.next() else {
            return Ok((self, None));
        };

        let bundle_id = bundle.bundle_id();
        // built once per bundle: it holds a copy of the witness transaction and its id
        let witness = Witness::with(witness_tx.clone(), anchor.dbc_proof.clone());
        let witness_id = witness.txid;
        self.witnesses
            .entry(witness_id)
            .or_insert_with(|| PendingWitness {
                bundle_id,
                spv_proof: spv_proof.cloned(),
                ord: None,
            });
        let task = WitnessTask {
            bundle_id,
            txid: witness_id,
            spv_proof: spv_proof.cloned(),
            layer1: self.chain_net.layer1(),
        };

        // the anchor commits to the whole bundle, not to its single transitions
        self.validate_anchor(bundle_id, &witness, anchor)?;
        for known_transition in &bundle.known_transitions {
            self.validate_transition(known_transition, bundle, bundle_id, &witness)?;
            let KnownTransition { opid, transition } = known_transition;
            self.process_assignments(*opid, Some(witness_id), &transition.assignments)?;
            // each transition is connected once
            if let Some(ref mut dag_info) = self.ops_dag {
                dag_info.borrow_mut().connect_transition(transition, *opid);
            }
        }

        Ok((self, Some(task)))
    }

    /// Ends phase 1, validating any bundle not yet visited.
    ///
    /// Safe to call at any point: it drives [`Self::next_bundle`] to exhaustion
    /// first, so a caller that ignored the walk gets the same result as one that
    /// drove it to the end.
    ///
    /// When `build_ops_dag` is set, the DAG has no duplicated edges.
    pub fn finish(mut self) -> Result<PendingValidation, ValidationError> {
        loop {
            let (validator, task) = self.next_bundle()?;
            self = validator;
            if task.is_none() {
                break;
            }
        }

        let ops_dag = self.ops_dag.map(RefCell::into_inner);

        Ok(PendingValidation {
            warnings: Vec::new(),
            ops_dag,
            chain_net: self.chain_net,
            safe_height: self.safe_height,
            witnesses: self.witnesses,
            pending_claims: self.pending_claims.into_inner(),
            resolved_claims: BTreeSet::new(),
            unsafe_history: HashMap::new(),
        })
    }

    // *** PART I: Validating business logic
    fn validate_genesis(&mut self) -> Result<(), ValidationError> {
        // [VALIDATION]: Validate genesis, making sure that we were supplied
        //               with the schema that corresponds to the schema of
        //               the contract genesis
        let genesis = self.consignment.genesis().clone();
        let claims = self.schema_rules.validate_state(
            OrdOpRef::Genesis(&genesis),
            self.contract_state.clone(),
            &BTreeMap::new(),
        )?;
        self.pending_claims.borrow_mut().extend(claims);
        let contract_id = genesis.id();
        self.process_assignments(contract_id, None, &genesis.assignments)?;
        Ok(())
    }

    fn process_assignments(
        &self,
        opid: OpId,
        witness_id: Option<Txid>,
        assignments: &Assignments<impl ExposedSeal>,
    ) -> Result<(), ValidationError> {
        if let Some(dag_info) = &self.ops_dag {
            dag_info.borrow_mut().register_op(opid);
        }
        for (ty, ass) in assignments.iter() {
            for no in 0..ass.len_u16() {
                let opout = Opout::new(opid, *ty, no);
                let Ok(revealed_assign) = ass.to_revealed_assign_at(no, witness_id) else {
                    continue;
                };
                self.opout_assigns
                    .borrow_mut()
                    .insert(opout, revealed_assign);
            }
        }
        Ok(())
    }

    /// Anchor validation.
    ///
    /// Checks that the witness transaction commits, through the deterministic
    /// bitcoin commitment of the anchor's DBC proof, to a multi-protocol
    /// commitment which contains the bundle under the current contract.
    ///
    /// The anchor is the same for all the transitions of the bundle, so it is
    /// verified once per bundle: each transition then only checks that the
    /// witness transaction spends the outpoints of its seals.
    fn validate_anchor(
        &self,
        bundle_id: BundleId,
        witness: &Witness<DbcProof>,
        anchor: &EAnchor,
    ) -> Result<(), ValidationError> {
        let message = mpc::Message::from(bundle_id);
        // [VALIDATION]: Checking anchor MPC commitment
        let commitment = anchor.convolve(self.contract_id, message).map_err(|err| {
            // The operation is not committed to bitcoin transaction graph!
            ValidationError::InvalidConsignment(Failure::MpcInvalid(
                bundle_id,
                witness.txid,
                Box::new(err),
            ))
        })?;
        // [VALIDATION]: Verify commitment
        anchor
            .dbc_proof
            .verify(&commitment, &witness.tx)
            .map_err(|err| {
                ValidationError::InvalidConsignment(match err {
                    DbcError::NoDbcOutput => Failure::NoDbcOutput(witness.txid),
                    DbcError::MethodMismatch(_) => {
                        Failure::InvalidProofType(witness.txid, anchor.dbc_proof.method())
                    }
                    err => Failure::SealsInvalid(
                        bundle_id,
                        witness.txid,
                        VerifyError::Dbc(err).to_string(),
                    ),
                })
            })
    }

    fn validate_transition(
        &self,
        known_transition: &KnownTransition,
        bundle: &TransitionBundle,
        bundle_id: BundleId,
        witness: &Witness<DbcProof>,
    ) -> Result<(), ValidationError> {
        let KnownTransition { opid, transition } = known_transition;
        let opid = *opid;
        if opid != transition.id() {
            return Err(ValidationError::InvalidConsignment(Failure::TransitionIdMismatch(
                opid,
                transition.id(),
            )));
        }
        if transition.contract_id() != self.contract_id {
            return Err(ValidationError::InvalidConsignment(Failure::ContractMismatch(
                opid,
                transition.contract_id(),
            )));
        }
        let mut state_by_type = BTreeMap::<AssignmentType, Vec<RevealedState>>::new();
        let mut seals = BTreeSet::<BlindSeal<Txid>>::new();
        for input in &transition.inputs {
            if bundle.input_map.get(&input).is_none_or(|v| *v != opid) {
                return Err(ValidationError::InvalidConsignment(
                    Failure::InputMapTransitionMismatch(bundle_id, opid, input),
                ));
            }
            let (seal, state) = self
                .opout_assigns
                .borrow_mut()
                .remove(&input)
                .and_then(RevealedAssign::into_revealed)
                .ok_or(ValidationError::InvalidConsignment(Failure::NoPrevState(opid, input)))?;
            seals.push(seal);
            state_by_type.entry(input.ty).or_default().push(state);
            if !self.input_opouts.borrow_mut().insert(input) {
                return Err(ValidationError::InvalidConsignment(Failure::CyclicGraph(input)));
            };
        }
        // [VALIDATION]: CHECKING SINGLE-USE-SEALS
        witness
            .verify_seal_outpoints_spent(seals.iter())
            .map_err(|err| {
                let failure = match err {
                    VerifyError::NullSeal => Failure::NullSeal(bundle_id, witness.txid),
                    other => Failure::SealsInvalid(bundle_id, witness.txid, other.to_string()),
                };
                ValidationError::InvalidConsignment(failure)
            })?;
        let claims = self.schema_rules.validate_state(
            OrdOpRef::Transition(transition, witness.txid, bundle_id),
            self.contract_state.clone(),
            &state_by_type,
        )?;
        self.pending_claims.borrow_mut().extend(claims);
        Ok(())
    }
}

#[cfg(test)]
mod test {
    use bitcoin::block::{Header, Version};
    use bitcoin::hashes::Hash;
    use bitcoin::{BlockHash, CompactTarget, TxMerkleNode};

    use super::*;
    use crate::vm::WitnessPos;

    fn header() -> Header {
        Header {
            version: Version::ONE,
            prev_blockhash: BlockHash::all_zeros(),
            merkle_root: TxMerkleNode::all_zeros(),
            time: 1231006505,
            bits: CompactTarget::from_consensus(0x1d00ffff),
            nonce: 0,
        }
    }

    /// Resolver whose backend cannot serve block headers, hence not overriding
    /// [`ResolveWitness::get_block_header`].
    struct NoHeaders;
    impl ResolveWitness for NoHeaders {
        fn resolve_witness(&self, _: Txid) -> Result<WitnessStatus, WitnessResolverError> {
            Ok(WitnessStatus::Unresolved)
        }
        fn check_chain_net(&self, _: ChainNet) -> Result<(), WitnessResolverError> { Ok(()) }
    }

    /// Resolver which can serve block headers, hence able to verify SPV proofs.
    struct WithHeaders;
    impl ResolveWitness for WithHeaders {
        fn resolve_witness(&self, _: Txid) -> Result<WitnessStatus, WitnessResolverError> {
            Ok(WitnessStatus::Unresolved)
        }
        fn get_block_header(&self, _: NonZeroU32) -> Result<Header, WitnessResolverError> {
            Ok(header())
        }
        fn check_chain_net(&self, _: ChainNet) -> Result<(), WitnessResolverError> { Ok(()) }
    }

    fn get_block_header<R: ResolveWitness>(resolver: R) -> Result<Header, WitnessResolverError> {
        resolver.get_block_header(NonZeroU32::MIN)
    }

    #[test]
    fn header_support_is_opt_in() {
        assert_eq!(get_block_header(NoHeaders), Err(WitnessResolverError::NotSupported));
        assert_eq!(get_block_header(WithHeaders), Ok(header()));
    }

    #[test]
    fn reference_forwards_header_support() {
        assert_eq!(get_block_header(&NoHeaders), Err(WitnessResolverError::NotSupported));
        assert_eq!(get_block_header(&WithHeaders), Ok(header()));
    }

    #[test]
    fn checked_resolver_forwards_header_support() {
        assert_eq!(
            get_block_header(CheckedWitnessResolver { inner: NoHeaders }),
            Err(WitnessResolverError::NotSupported)
        );
        assert_eq!(get_block_header(CheckedWitnessResolver { inner: WithHeaders }), Ok(header()));
    }

    /// `resolve_witness` must reject an archived witness *without* recording its
    /// ordering: otherwise the rejected witness counts as resolved, and a caller
    /// that ignores the error and calls `finalize` gets a `Valid` status for a
    /// consignment whose witness was archived.
    #[test]
    fn archived_witness_stays_unresolved() {
        let txid = Txid::all_zeros();
        let bundle_id = BundleId::from([0xADu8; 32]);
        let mut pending = PendingValidation {
            warnings: vec![],
            ops_dag: None,
            chain_net: ChainNet::BitcoinTestnet4,
            safe_height: None,
            witnesses: BTreeMap::from([(txid, PendingWitness {
                bundle_id,
                spv_proof: None,
                ord: None,
            })]),
            pending_claims: BTreeSet::new(),
            resolved_claims: BTreeSet::new(),
            unsafe_history: HashMap::new(),
        };

        let err = pending
            .resolve_witness(WitnessResolution {
                txid,
                ord: WitnessOrd::Archived,
                warning: None,
            })
            .unwrap_err();
        assert_eq!(
            err,
            ValidationError::InvalidConsignment(Failure::SealNoPubWitness(bundle_id, txid))
        );
        assert!(
            !pending.is_resolved(),
            "an archived (rejected) witness must not count as resolved"
        );
    }

    /// Resolver whose best chain is shorter than the SPV proof's height, and
    /// which looks the witness up as `status`.
    struct BeyondTip {
        status: WitnessStatus,
    }
    impl ResolveWitness for BeyondTip {
        fn resolve_witness(&self, _: Txid) -> Result<WitnessStatus, WitnessResolverError> {
            Ok(self.status.clone())
        }
        fn get_block_header(&self, height: NonZeroU32) -> Result<Header, WitnessResolverError> {
            Err(WitnessResolverError::NoBlockAtHeight(height))
        }
        fn check_chain_net(&self, _: ChainNet) -> Result<(), WitnessResolverError> { Ok(()) }
    }

    fn beyond_tip_task() -> (WitnessTask, Tx, NonZeroU32) {
        let tx = Tx {
            version: bitcoin::transaction::Version::TWO,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: vec![],
            output: vec![],
        };
        let proof_height = NonZeroU32::new(200).unwrap();
        let task = WitnessTask {
            bundle_id: BundleId::from([0xADu8; 32]),
            txid: tx.compute_txid(),
            spv_proof: Some(SpvProof {
                block_height: proof_height,
                pos: 0,
                merkle: none!(),
            }),
            layer1: Layer1::Bitcoin,
        };
        (task, tx, proof_height)
    }

    fn mined_at(height: u32) -> WitnessOrd {
        WitnessOrd::Mined(
            WitnessPos::bitcoin(NonZeroU32::new(height).unwrap(), 1231006505).unwrap(),
        )
    }

    /// A proof beyond the tip of a witness mined at another height is wrong for
    /// this chain: the witness takes the looked up ordering, the proof being
    /// reported as invalid, as one failing to verify would be.
    #[test]
    fn proof_beyond_tip_of_witness_mined_elsewhere_is_invalid() {
        let (task, tx, _) = beyond_tip_task();
        let ord = mined_at(100);
        let resolver = CheckedWitnessResolver {
            inner: BeyondTip {
                status: WitnessStatus::Resolved(tx, ord),
            },
        };
        assert_eq!(
            task.resolve(&resolver),
            Ok(WitnessResolution {
                txid: task.txid,
                ord,
                warning: Some(Warning::InvalidSpvProof(task.bundle_id, task.txid)),
            })
        );
    }

    /// A proof beyond the tip of a witness the resolver has in the mempool or
    /// sees mined at the proof's height may just be ahead of the resolver: it
    /// cannot be checked, so the witness takes the looked up ordering, as if the
    /// resolver served no headers.
    #[test]
    fn proof_beyond_tip_of_witness_not_mined_elsewhere_is_unchecked() {
        let (task, tx, proof_height) = beyond_tip_task();
        for ord in [WitnessOrd::Tentative, mined_at(proof_height.get())] {
            let resolver = CheckedWitnessResolver {
                inner: BeyondTip {
                    status: WitnessStatus::Resolved(tx.clone(), ord),
                },
            };
            assert_eq!(
                task.resolve(&resolver),
                Ok(WitnessResolution {
                    txid: task.txid,
                    ord,
                    warning: None,
                })
            );
        }
    }

    /// A proof beyond the tip does not save a witness the resolver doesn't know
    /// from being rejected, as it would be without a proof.
    #[test]
    fn proof_beyond_tip_of_unknown_witness_is_rejected() {
        let (task, _, _) = beyond_tip_task();
        let resolver = CheckedWitnessResolver {
            inner: BeyondTip {
                status: WitnessStatus::Unresolved,
            },
        };
        assert_eq!(
            task.resolve(&resolver),
            Err(ValidationError::InvalidConsignment(Failure::SealNoPubWitness(
                task.bundle_id,
                task.txid
            )))
        );
    }
}
