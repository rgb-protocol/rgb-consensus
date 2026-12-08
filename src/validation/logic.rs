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
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::rc::Rc;

use aluvm::data::Number;
use aluvm::isa::Instr;
use aluvm::library::LibSite;
use aluvm::reg::{Reg32, RegA};
use aluvm::Vm;
use amplify::confinement::Confined;
use amplify::Wrapper;
use strict_types::TypeSystem;

use super::validator::ValidationError;
use super::Failure;
use crate::schema::{AssignmentsSchema, GlobalSchema};
use crate::validation::SchemaRules;
use crate::vm::{
    Claim, ContractStateAccess, ContractStateEvolve, OpInfo, OrdOpRef, RgbIsa, VmContext,
};
use crate::{
    Assign, AssignmentType, Assignments, AssignmentsRef, ExposedSeal, ExposedState, GlobalState,
    GlobalStateSchema, GlobalValues, Inputs, MetaSchema, Metadata, OpId, Operation,
    OwnedStateSchema, RevealedState, Schema, SealClosingStrategy, Transition, TypedAssigns,
};

impl SchemaRules {
    /// Checks an operation against the schema, runs its validator script and
    /// evolves the contract state with it.
    ///
    /// This is [`Self::validate_structure`] followed by
    /// [`StructurallyValid::validate_script`] and by the evolution of
    /// `contract_state`: see them for what is checked, for what `prev_state`
    /// must be and for what the returned claims are worth.
    ///
    /// The schema, the type system and the AluVM libraries are the ones these
    /// rules were verified with, so they cannot be mismatched with each other.
    pub fn validate_state<S: ContractStateAccess + ContractStateEvolve>(
        &self,
        op: OrdOpRef,
        contract_state: Rc<RefCell<S>>,
        prev_state: &BTreeMap<AssignmentType, Vec<RevealedState>>,
    ) -> Result<BTreeSet<Claim>, ValidationError> {
        // We need to run scripts as the very last step, since before that
        // we need to make sure that the operation data match the schema, so
        // scripts are not required to validate the structure of the state
        let structure = self.validate_structure(op)?;
        let claims = structure.validate_script(contract_state.clone(), prev_state)?;
        if contract_state.borrow_mut().evolve_state(op).is_err() {
            return Err(ValidationError::InvalidConsignment(Failure::ContractStateFilled(
                structure.opid,
            )));
        }
        Ok(claims)
    }

    /// Checks the structure of an operation against the schema: the schema of
    /// a genesis and its seal closing strategy, or the transition type, and the
    /// types, the number of occurrences and the encoding of its metadata,
    /// global state, inputs and assignments.
    ///
    /// Nothing but the operation is needed, neither the contract state nor the
    /// state the operation spends: an input names the assignment type of the
    /// output it spends, and the schema constrains the inputs by type and
    /// number only. Whether those outputs exist, and what state they carry, is
    /// not checked.
    ///
    /// The validator script is not run, so none of the rules the schema
    /// enforces through it are checked. The returned [`StructurallyValid`] is
    /// what allows to run it.
    pub fn validate_structure<'op>(
        &'op self,
        op: OrdOpRef<'op>,
    ) -> Result<StructurallyValid<'op>, ValidationError> {
        let schema = self.schema();
        let types = self.types();
        let opid = op.id();

        let (metadata_schema, global_schema, inputs, assign_schema, validator, transition_type) =
            match op {
                OrdOpRef::Genesis(genesis) => {
                    let schema_id = schema.schema_id();
                    if genesis.schema_id != schema_id {
                        return Err(ValidationError::InvalidConsignment(Failure::SchemaMismatch {
                            expected: genesis.schema_id,
                            actual: schema_id,
                        }));
                    }
                    if genesis.seal_closing_strategy != SealClosingStrategy::FirstOpretOrTapret {
                        return Err(ValidationError::InvalidConsignment(
                            Failure::SchemaUnknownSealClosingStrategy(
                                opid,
                                genesis.seal_closing_strategy,
                            ),
                        ));
                    }
                    (
                        &schema.genesis.metadata,
                        &schema.genesis.globals,
                        None,
                        &schema.genesis.assignments,
                        schema.genesis.validator,
                        None::<u16>,
                    )
                }
                OrdOpRef::Transition(
                    Transition {
                        transition_type,
                        inputs,
                        ..
                    },
                    ..,
                ) => {
                    let transition_schema = match schema.transitions.get(transition_type) {
                        None => {
                            return Err(ValidationError::InvalidConsignment(
                                Failure::SchemaUnknownTransitionType(opid, *transition_type),
                            ));
                        }
                        Some(transition_details) => &transition_details.transition_schema,
                    };

                    (
                        &transition_schema.metadata,
                        &transition_schema.globals,
                        Some((inputs, &transition_schema.inputs)),
                        &transition_schema.assignments,
                        transition_schema.validator,
                        Some(transition_type.into_inner()),
                    )
                }
            };

        schema.validate_metadata(opid, op.metadata(), metadata_schema, types)?;
        schema.validate_global_state(opid, op.globals(), global_schema, types)?;
        // a genesis has no inputs
        let input_counts = match inputs {
            Some((inputs, input_schema)) => schema.validate_inputs(opid, inputs, input_schema)?,
            None => BTreeMap::new(),
        };
        match op.assignments() {
            AssignmentsRef::Genesis(assignments) => {
                schema.validate_new_state(opid, assignments, assign_schema, types)?
            }
            AssignmentsRef::Graph(assignments) => {
                schema.validate_new_state(opid, assignments, assign_schema, types)?
            }
        };

        Ok(StructurallyValid {
            rules: self,
            op,
            opid,
            validator,
            transition_type,
            input_counts,
        })
    }
}

/// An operation whose structure matches the schema: the proof that
/// [`SchemaRules::validate_structure`] accepted it.
///
/// Validator scripts rely on the structure of the operation they check, so
/// running one takes this proof, which can't be built in any other way and
/// which is bound to the rules that gave it.
#[derive(Clone, Debug)]
pub struct StructurallyValid<'op> {
    rules: &'op SchemaRules,
    op: OrdOpRef<'op>,
    opid: OpId,
    /// The validator script the schema defines for the operation, if any.
    validator: Option<LibSite>,
    /// The transition type the validator is entered with: none for a genesis.
    transition_type: Option<u16>,
    /// The number of inputs of the operation, by the assignment type they
    /// name.
    input_counts: BTreeMap<AssignmentType, u16>,
}

impl StructurallyValid<'_> {
    /// Runs the validator script the schema defines for the operation,
    /// returning the claims the script pushed.
    ///
    /// The script may read the global state of the contract (`cnc` and `ldc`
    /// instructions), so `contract_state` must be the state of the contract
    /// right before the operation: a script run against any other state gives
    /// no verdict on the operation. The state is only read, never evolved.
    ///
    /// `prev_state` is the state assigned by the outputs the operation spends:
    /// one state per input, under the assignment type of the input and in the
    /// order of the inputs, so nothing for a genesis. A `prev_state` holding
    /// more or fewer states of a type than the operation has inputs of that
    /// type is refused with [`Failure::PrevStateMismatch`]. The states
    /// themselves can't be checked: the script is given the ones it gets here
    /// as what the operation spends, so the verdict holds only if they are the
    /// ones those outputs really carry.
    ///
    /// `Ok` is the verdict of the script alone, and its claims are still to be
    /// resolved: a claim is what the script demands from outside the contract,
    /// not something it checked. A claim commits to the witness transaction
    /// the operation was given with, which nothing here ties to the operation:
    /// that is up to who checks the anchor of its bundle.
    pub fn validate_script<S: ContractStateAccess>(
        &self,
        contract_state: Rc<RefCell<S>>,
        prev_state: &BTreeMap<AssignmentType, Vec<RevealedState>>,
    ) -> Result<BTreeSet<Claim>, ValidationError> {
        let opid = self.opid;

        let input_counts = self
            .input_counts
            .iter()
            .map(|(ty, count)| (ty, usize::from(*count)));
        if !prev_state
            .iter()
            .map(|(ty, state)| (ty, state.len()))
            .eq(input_counts)
        {
            return Err(ValidationError::InvalidConsignment(Failure::PrevStateMismatch(opid)));
        }

        let op_info = OpInfo::with(opid, &self.op, prev_state);
        let context = VmContext {
            op_info,
            contract_state,
            pending_claims: RefCell::new(BTreeSet::new()),
        };

        if let Some(validator) = self.validator {
            let scripts = self.rules.scripts();
            let mut vm = Vm::<Instr<RgbIsa<S>>>::new();
            if let Some(ty) = self.transition_type {
                vm.registers.set_n(RegA::A16, Reg32::Reg0, ty);
            }
            if let Some(script) = scripts.get(&validator.lib) {
                let script_id = script.id();
                if script_id != validator.lib {
                    return Err(ValidationError::InvalidConsignment(Failure::ScriptIDMismatch(
                        opid,
                        validator.lib,
                        script_id,
                    )));
                }
            } else {
                return Err(ValidationError::InvalidConsignment(Failure::MissingScript(
                    opid,
                    validator.lib,
                )));
            }
            if !vm.exec(validator, |id| scripts.get(&id), &context) {
                let error_code: Option<Number> = vm.registers.get_n(RegA::A8, Reg32::Reg0).into();
                return Err(ValidationError::InvalidConsignment(Failure::ScriptFailure(
                    opid,
                    error_code.map(u8::from),
                    None,
                )));
            }
        }
        Ok(context.pending_claims.into_inner())
    }
}

impl Schema {
    fn validate_metadata(
        &self,
        opid: OpId,
        metadata: &Metadata,
        metadata_schema: &MetaSchema,
        types: &TypeSystem,
    ) -> Result<(), ValidationError> {
        for type_id in metadata.keys().copied() {
            if !metadata_schema.as_unconfined().contains(&type_id) {
                return Err(ValidationError::InvalidConsignment(Failure::SchemaUnknownMetaType(
                    opid, type_id,
                )));
            }
        }

        for type_id in metadata_schema {
            let Some(value) = metadata.get(type_id) else {
                return Err(ValidationError::InvalidConsignment(Failure::SchemaNoMetadata(
                    opid, *type_id,
                )));
            };

            let sem_id = self
                .meta_types
                .get(type_id)
                .expect(
                    "if this metadata type were absent, the schema would not be able to pass the \
                     internal validation and we would not reach this point",
                )
                .sem_id;

            if types
                .strict_deserialize_type(sem_id, value.as_ref())
                .is_err()
            {
                return Err(ValidationError::InvalidConsignment(Failure::SchemaInvalidMetadata(
                    opid, sem_id,
                )));
            };
        }

        Ok(())
    }

    fn validate_global_state(
        &self,
        opid: OpId,
        global: &GlobalState,
        global_schema: &GlobalSchema,
        types: &TypeSystem,
    ) -> Result<(), ValidationError> {
        for field_id in global.keys() {
            if !global_schema.contains_key(field_id) {
                return Err(ValidationError::InvalidConsignment(
                    Failure::SchemaUnknownGlobalStateType(opid, *field_id),
                ));
            }
        }

        for (type_id, occ) in global_schema {
            let set = global
                .get(type_id)
                .cloned()
                .map(GlobalValues::into_inner)
                .map(Confined::release)
                .unwrap_or_default();

            let GlobalStateSchema { sem_id, max_items } = self
                .global_types
                .get(type_id)
                .expect(
                    "if the field were absent, the schema would not be able to pass the internal \
                     validation and we would not reach this point",
                )
                .global_state_schema;

            // Checking number of field occurrences
            let count = set.len() as u16;
            if let Err(err) = occ.check(count) {
                return Err(ValidationError::InvalidConsignment(
                    Failure::SchemaGlobalStateOccurrences(opid, *type_id, err),
                ));
            }
            if count as u32 > max_items.to_u32() {
                return Err(ValidationError::InvalidConsignment(Failure::SchemaGlobalStateLimit(
                    opid, *type_id, count, max_items,
                )));
            }

            // Validating data types
            for data in set {
                if types
                    .strict_deserialize_type(sem_id, data.as_ref())
                    .is_err()
                {
                    return Err(ValidationError::InvalidConsignment(
                        Failure::SchemaInvalidGlobalValue(opid, *type_id, sem_id),
                    ));
                };
            }
        }

        Ok(())
    }

    /// Checks the inputs against the schema, returning their number by the
    /// assignment type they name.
    fn validate_inputs(
        &self,
        id: OpId,
        inputs: &Inputs,
        assign_schema: &AssignmentsSchema,
    ) -> Result<BTreeMap<AssignmentType, u16>, ValidationError> {
        // an input names the assignment type of the output it spends
        let mut input_counts = BTreeMap::<AssignmentType, u16>::new();
        for input in inputs {
            *input_counts.entry(input.ty).or_default() += 1;
        }
        let type_ids = input_counts
            .keys()
            .chain(assign_schema.keys())
            .collect::<HashSet<_>>();
        for type_id in type_ids {
            let Some(schema_occurrences) = assign_schema.get(type_id) else {
                return Err(ValidationError::InvalidConsignment(
                    Failure::SchemaUnknownAssignmentType(id, *type_id),
                ));
            };
            let len = input_counts.get(type_id).copied().unwrap_or(0);
            if let Err(err) = schema_occurrences.check(len) {
                return Err(ValidationError::InvalidConsignment(Failure::SchemaInputOccurrences(
                    id, *type_id, err,
                )));
            }
        }

        Ok(input_counts)
    }

    fn validate_new_state<Seal: ExposedSeal>(
        &self,
        id: OpId,
        new_state: &Assignments<Seal>,
        assign_schema: &AssignmentsSchema,
        types: &TypeSystem,
    ) -> Result<(), ValidationError> {
        let type_ids = new_state
            .keys()
            .chain(assign_schema.keys())
            .collect::<HashSet<_>>();
        for type_id in type_ids {
            let Some(schema_occurrences) = assign_schema.get(type_id) else {
                return Err(ValidationError::InvalidConsignment(
                    Failure::SchemaUnknownAssignmentType(id, *type_id),
                ));
            };
            let len = new_state
                .get(type_id)
                .map(TypedAssigns::len_u16)
                .unwrap_or(0);
            if let Err(err) = schema_occurrences.check(len) {
                return Err(ValidationError::InvalidConsignment(
                    Failure::SchemaAssignmentOccurrences(id, *type_id, err),
                ));
            }
            let assignment = &self
                .owned_types
                .get(type_id)
                .expect(
                    "If the assignment were absent, the schema would not be able to pass the \
                     internal validation and we would not reach this point",
                )
                .owned_state_schema;
            match new_state.get(type_id) {
                None => Ok(()),
                Some(TypedAssigns::Declarative(set)) => set
                    .iter()
                    .try_for_each(|data| assignment.validate(id, *type_id, data, types)),
                Some(TypedAssigns::Fungible(set)) => set
                    .iter()
                    .try_for_each(|data| assignment.validate(id, *type_id, data, types)),
                Some(TypedAssigns::Structured(set)) => set
                    .iter()
                    .try_for_each(|data| assignment.validate(id, *type_id, data, types)),
            }?;
        }

        Ok(())
    }
}

impl OwnedStateSchema {
    pub fn validate<State: ExposedState, Seal: ExposedSeal>(
        &self,
        opid: OpId,
        state_type: AssignmentType,
        data: &Assign<State, Seal>,
        type_system: &TypeSystem,
    ) -> Result<(), ValidationError> {
        match (self, data.state.state_data()) {
            (OwnedStateSchema::Declarative, RevealedState::Void) => {}
            (OwnedStateSchema::Fungible(schema), RevealedState::Fungible(v))
                if v.as_inner().fungible_type() != *schema =>
            {
                return Err(ValidationError::InvalidConsignment(Failure::FungibleTypeMismatch {
                    opid,
                    state_type,
                    expected: *schema,
                    found: v.as_inner().fungible_type(),
                }));
            }
            (OwnedStateSchema::Fungible(_), RevealedState::Fungible(_)) => {}
            (OwnedStateSchema::Structured(sem_id), RevealedState::Structured(data)) => {
                if type_system
                    .strict_deserialize_type(*sem_id, data.as_ref())
                    .is_err()
                {
                    return Err(ValidationError::InvalidConsignment(
                        Failure::SchemaInvalidOwnedValue(opid, state_type, *sem_id),
                    ));
                };
            }
            // all other options are mismatches
            (state_schema, found) => {
                return Err(ValidationError::InvalidConsignment(Failure::StateTypeMismatch {
                    opid,
                    state_type,
                    expected: state_schema.state_type(),
                    found: found.state_type(),
                }));
            }
        }
        Ok(())
    }
}
